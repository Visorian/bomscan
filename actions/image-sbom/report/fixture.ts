/*
 * Synthetic inputs for the report tests: a repository with manifests and a Dockerfile committed at
 * one build commit, the image bundle the action would write for it, scanner results in OSV-Scanner's
 * JSON shape, source evidence and Dependabot alerts. Advisory identifiers are made up. Nothing here
 * runs a scanner or calls GitHub.
 */
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

interface Advisory {
  readonly id: string
  readonly aliases: readonly string[]
  /** OSV-Scanner's group score; empty for none. */
  readonly score: string
  readonly summary: string
  readonly fixed: string
}

interface Installed {
  readonly ecosystem: string
  readonly name: string
  readonly version: string
  readonly purl: string
  readonly advisories: readonly Advisory[]
  /** Whether the image's SBOM lists the package; false for one only a lockfile declares. */
  readonly shipped?: boolean
}

interface EvidenceSpec {
  readonly services: readonly string[]
  readonly ecosystem: string
  readonly name: string
  readonly path: string
  readonly line: number
  readonly text: string
  readonly manifests?: readonly string[]
}

const FILES: Readonly<Record<string, string>> = {
  Dockerfile: [
    'FROM debian:12.7-slim',
    'WORKDIR /app',
    'RUN apt-get update && apt-get install -y --no-install-recommends openssl',
    'COPY . .',
    '',
  ].join('\n'),
  'go.mod': ['module example.com/app', '', 'require golang.org/x/net v0.20.0', ''].join('\n'),
  'services/api/package.json': [
    '{',
    '  "name": "api",',
    '  "dependencies": {',
    '    "lodash": "4.17.20",',
    '    "minimist": "1.2.5"',
    '  }',
    '}',
    '',
  ].join('\n'),
  'services/web/package-lock.json': '{"lockfileVersion": 3}\n',
  'services/web/package.json': [
    '{',
    '  "name": "web",',
    '  "dependencies": {',
    '    "lodash": "4.17.20"',
    '  }',
    '}',
    '',
  ].join('\n'),
}

const SERVICES = ['api', 'web', 'jobs', 'mail', 'cron'] as const

const LODASH: Advisory = {
  aliases: ['CVE-2026-10001'],
  fixed: '4.17.21',
  id: 'GHSA-2222-3333-4444',
  score: '9.8',
  summary: 'Prototype pollution in lodash',
}
const OPENSSL: Advisory = {
  aliases: ['CVE-2026-10002'],
  fixed: '3.0.16-1~deb12u1',
  id: 'DEBIAN-CVE-2026-10002',
  score: '7.5',
  summary: 'openssl: buffer over-read',
}
const NET: Advisory = {
  aliases: ['GHSA-5555-6666-7777', 'CVE-2026-10003'],
  fixed: '0.23.0',
  id: 'GO-2026-1003',
  score: '9.1',
  summary: 'Excessive memory growth in golang.org/x/net/http2',
}

function npm(
  name: string,
  version: string,
  advisories: readonly Advisory[],
  shipped = true,
): Installed {
  return {
    advisories,
    ecosystem: 'npm',
    name,
    purl: `pkg:npm/${name}@${version}`,
    shipped,
    version,
  }
}

const lodash = npm('lodash', '4.17.20', [LODASH])
const openssl: Installed = {
  advisories: [OPENSSL],
  ecosystem: 'Debian:12',
  name: 'openssl',
  purl: 'pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&upstream=openssl%403.0.15-1~deb12u1&distro=debian-12',
  version: '3.0.15-1~deb12u1',
}
const net: Installed = {
  advisories: [NET],
  ecosystem: 'Go',
  name: 'golang.org/x/net',
  purl: 'pkg:golang/golang.org/x/net@v0.20.0',
  version: '0.20.0',
}
const minimist = npm('minimist', '1.2.5', [
  { aliases: [], fixed: '1.2.6', id: 'GHSA-mmmm-0000-0001', score: '5.3', summary: 'medium' },
])
const leftPad = npm('left-pad', '1.0.0', [
  { aliases: [], fixed: '1.0.1', id: 'GHSA-llll-0000-0001', score: '2.0', summary: 'low' },
])
const unrated = npm('ua-parse', '0.1.0', [
  { aliases: [], fixed: '0.1.1', id: 'GHSA-uuuu-0000-0001', score: '', summary: 'unrated' },
])
const lockfileOnly = npm(
  'devtool',
  '1.0.0',
  [{ aliases: [], fixed: '1.0.1', id: 'GHSA-dddd-0000-0001', score: '9.9', summary: 'dev only' }],
  false,
)

/** What each service ships by default. */
function defaultInstalls(): Record<string, Installed[]> {
  return {
    api: [lodash, openssl, net, minimist, leftPad, unrated, lockfileOnly],
    cron: [net],
    jobs: [net],
    mail: [net],
    web: [lodash, net],
  }
}

function defaultEvidence(): EvidenceSpec[] {
  return [
    {
      ecosystem: 'npm',
      line: 4,
      name: 'lodash',
      path: 'services/api/package.json',
      services: ['api'],
      text: '"lodash"',
    },
    {
      ecosystem: 'npm',
      line: 4,
      manifests: ['services/web/package-lock.json'],
      name: 'lodash',
      path: 'services/web/package.json',
      services: ['web'],
      text: '"lodash"',
    },
    {
      ecosystem: 'Debian',
      line: 3,
      name: 'openssl',
      path: 'Dockerfile',
      services: ['api'],
      text: 'openssl',
    },
    {
      ecosystem: 'Go',
      line: 3,
      name: 'golang.org/x/net',
      path: 'go.mod',
      services: [...SERVICES],
      text: 'golang.org/x/net',
    },
  ]
}

function osvOf(installs: readonly Installed[]): unknown {
  return {
    results: [
      {
        packages: installs.map((installed) => ({
          groups: installed.advisories.map((advisory) => ({
            aliases: [advisory.id, ...advisory.aliases],
            ids: [advisory.id],
            max_severity: advisory.score,
          })),
          package: {
            ecosystem: installed.ecosystem,
            name: installed.name,
            purl: installed.purl,
            version: installed.version,
          },
          vulnerabilities: installed.advisories.map((advisory) => ({
            affected: [
              {
                package: { ecosystem: installed.ecosystem, name: installed.name },
                ranges: [
                  {
                    events: [{ introduced: '0' }, { fixed: advisory.fixed }],
                    type: 'ECOSYSTEM',
                  },
                ],
              },
            ],
            aliases: advisory.aliases,
            id: advisory.id,
            summary: advisory.summary,
          })),
        })),
        source: { path: '/scan/sbom.cdx.json', type: 'lockfile' },
      },
    ],
  }
}

function sbomOf(installs: readonly Installed[]): unknown {
  return {
    bomFormat: 'CycloneDX',
    components: installs
      .filter((installed) => installed.shipped !== false)
      .map((installed) => ({
        name: installed.name,
        purl: installed.purl,
        type: 'library',
        version: installed.version,
      })),
    specVersion: '1.6',
  }
}

/** The git environment of a fixture repository, free of the host's configuration. */
const GIT_ENV = {
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_AUTHOR_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'Test',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_SYSTEM: '/dev/null',
  PATH: process.env['PATH'] ?? '/usr/bin:/bin',
}

/** A repository with the fixture's files at one commit, and that commit. */
function repository(
  parent: string,
  files: Readonly<Record<string, string>> = FILES,
): { root: string; sha: string } {
  const root = join(parent, 'repository')
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), content)
  }
  const git = (...args: string[]): string =>
    execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', env: GIT_ENV }).trim()
  git('init', '--quiet', '-b', 'main')
  git('add', '.')
  git('commit', '--quiet', '-m', 'build')
  return { root, sha: git('rev-parse', 'HEAD') }
}

interface FindingsImage {
  readonly service: string
  readonly digest: string
  readonly status: 'complete' | 'failed'
  readonly osv?: unknown
}

/** A bomscan.findings/v1 document as the fixture writes it, before a scenario changes it. */
interface FindingsDocument {
  readonly schema: string
  readonly build: { readonly sha: string }
  readonly scanner: { readonly name: string; readonly version: string }
  readonly status: 'complete' | 'incomplete'
  readonly images: readonly FindingsImage[]
}

interface Scenario {
  /** Files to commit, replacing or adding to the fixture's. */
  readonly files?: Readonly<Record<string, string>>
  readonly services?: readonly string[]
  readonly installs?: Readonly<Record<string, readonly Installed[]>>
  readonly evidence?: readonly EvidenceSpec[] | null
  /** The digest of each image; defaults to one per service. */
  readonly digest?: (service: string, index: number) => string
  /** Lists images, scanner results and evidence services in reverse. */
  readonly reversed?: boolean
  readonly findings?: (document: FindingsDocument) => FindingsDocument
  readonly bundleSha?: string
  readonly evidenceSha?: string
}

interface Built {
  readonly directory: string
  readonly root: string
  readonly sha: string
  readonly bundle: string
  readonly findings: string
  readonly evidence: string
  readonly services: readonly string[]
}

function digestOf(index: number, salt = 'a'): string {
  return `sha256:${salt.repeat(63)}${index.toString(16)}`
}

/** Writes a scenario's files to a new temporary directory. */
function build(scenario: Scenario = {}): Built {
  const directory = mkdtempSync(join(tmpdir(), 'bomscan-report-test-'))
  const { root, sha } = repository(directory, { ...FILES, ...scenario.files })
  const services = scenario.services ?? SERVICES
  const installs = scenario.installs ?? defaultInstalls()
  const digest = scenario.digest ?? ((_service: string, index: number) => digestOf(index))
  const ordered = (list: readonly string[]): string[] =>
    scenario.reversed === true ? list.toReversed() : [...list]
  const images = ordered(services).map((service) => ({
    digest: digest(service, services.indexOf(service)),
    installs: installs[service] ?? [],
    service,
  }))
  const bundle = {
    build: {
      runId: 1,
      runUrl: 'https://github.com/example/app/actions/runs/1',
      sha: scenario.bundleSha ?? sha,
    },
    images: images.map((image) => ({
      digest: image.digest,
      reference: `registry.example/${image.service}@${image.digest}`,
      sbom: sbomOf(image.installs),
      service: image.service,
      source: 'engine',
    })),
    scannedAt: '2026-12-01T00:00:00Z',
    schema: 'bomscan.sboms/v1',
  }
  const findingsDocument: FindingsDocument = {
    build: { sha: scenario.bundleSha ?? sha },
    images: images.map((image) => ({
      digest: image.digest,
      osv: osvOf(image.installs),
      service: image.service,
      status: 'complete',
    })),
    scanner: { name: 'osv-scanner', version: '2.7.1' },
    schema: 'bomscan.findings/v1',
    status: 'complete',
  }
  const evidence =
    scenario.evidence === null
      ? null
      : {
          build: { sha: scenario.evidenceSha ?? sha },
          packages: (scenario.evidence ?? defaultEvidence()).map((entry) => ({
            ecosystem: entry.ecosystem,
            location: { line: entry.line, path: entry.path, text: entry.text },
            manifests: entry.manifests ?? [],
            name: entry.name,
            services: ordered(entry.services),
          })),
          schema: 'bomscan.source-evidence/v1',
        }
  const paths = {
    bundle: join(directory, 'bomscan-sboms.json'),
    evidence: evidence === null ? '' : join(directory, 'evidence.json'),
    findings: join(directory, 'findings.json'),
  }
  writeFileSync(paths.bundle, JSON.stringify(bundle))
  writeFileSync(
    paths.findings,
    JSON.stringify((scenario.findings ?? ((document) => document))(findingsDocument)),
  )
  if (evidence !== null) {
    writeFileSync(paths.evidence, JSON.stringify(evidence))
  }
  return { ...paths, directory, root, services, sha }
}

/** A Dependabot alert as the REST API lists it. */
function alert(options: {
  readonly number: number
  readonly state: 'open' | 'dismissed' | 'auto_dismissed' | 'fixed'
  readonly ecosystem?: string
  readonly name?: string
  readonly ghsa?: string
  readonly cve?: string | null
  readonly manifest?: string | null
  readonly scope?: 'runtime' | 'development' | null
  readonly range?: string
}): unknown {
  const ghsa = options.ghsa ?? LODASH.id
  const cve = options.cve === undefined ? 'CVE-2026-10001' : options.cve
  return {
    auto_dismissed_at: options.state === 'auto_dismissed' ? '2026-11-01T00:00:00Z' : null,
    dependency: {
      manifest_path:
        options.manifest === undefined ? 'services/api/package.json' : options.manifest,
      package: { ecosystem: options.ecosystem ?? 'npm', name: options.name ?? 'lodash' },
      scope: options.scope === undefined ? 'runtime' : options.scope,
    },
    number: options.number,
    security_advisory: {
      cve_id: cve,
      ghsa_id: ghsa,
      identifiers: [
        { type: 'GHSA', value: ghsa },
        ...(cve === null ? [] : [{ type: 'CVE', value: cve }]),
      ],
    },
    security_vulnerability: {
      first_patched_version: { identifier: '4.17.21' },
      package: { ecosystem: options.ecosystem ?? 'npm', name: options.name ?? 'lodash' },
      severity: 'critical',
      vulnerable_version_range: options.range ?? '< 4.17.21',
    },
    state: options.state,
  }
}

export {
  alert,
  build,
  defaultEvidence,
  defaultInstalls,
  digestOf,
  LODASH,
  lodash,
  net,
  npm,
  openssl,
  SERVICES,
}
export type { Advisory, Built, EvidenceSpec, FindingsDocument, Installed, Scenario }
