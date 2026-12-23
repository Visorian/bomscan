import { execFileSync } from 'node:child_process'
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { parseMitreCve } from '@visorian/bomscan-matching'
import { afterEach, beforeAll, beforeEach, expect, it } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import { openDatabase } from './database.ts'
import { findingsFeed } from './findings-feed.ts'
import { matchRepository, repositoryFindings } from './findings.ts'
import type { StoredFinding } from './findings.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import type { Recording } from './github-replay.ts'
import { GitHub } from './github.ts'
import { COMPUTED, components, parseArtifact } from './image-artifacts.ts'
import { refreshImageInventories, saveInventory } from './image-inventory.ts'
import { searchInventories } from './inventory-search.ts'
import { refreshLockfiles, storedLockfiles } from './lockfile-collector.ts'
import { saveBuilt } from './lockfile-store.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { refresh, refreshRepositories } from './refresh.ts'
import { ProcessError, runProcess } from './run-process.ts'

/*
 * GitHub responses come from the recordings of scripts/record-lockfiles.ts, record-refresh.ts and
 * record-image-artifacts.ts; OSV's advisories from scripts/record-advisories.ts, which fetched them
 * from api.osv.dev for exactly these inventories. osv-scanner matches against them offline, so
 * every run here gets the same advisories.
 */
const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const lockfileRepositories = [
  'antfu-collective/ni',
  'elysiajs/elysia',
  'junegunn/fzf',
  'anomalyco/opentui',
  'vitejs/create-vite-app',
]
const refreshed = ['darkroomengineering/satus', 'linxule/mcp-music-studio']
const images = { branch: 'feat/plan-1-bomscan', repository: 'Visorian/bomscan' }
const IMAGE_FILE = /^images\/(?<index>\d+)\.cdx\.json$/u
const LOCKFILE = /^lockfiles\/(?<path>.+)$/u
const BODY_DOWNLOAD = /\/git\/(?:trees|blobs)\/|\/zip$/u
// CVSS qualitative ratings, as osv-scanner's max_severity is read.
const ratings = [
  [9, 'critical'],
  [7, 'high'],
  [4, 'medium'],
  [0, 'low'],
] as const

let scanner: OsvScanner
let advisories: { records: unknown[]; ecosystems: string[] }
let directory = ''
let database: Database

beforeAll(async () => {
  scanner = await provideOsvScanner(join(root, '.data', 'tools'))
  const recorded = fields(parse(await readFile(fixture('osv/advisories.json'), 'utf8')))
  advisories = {
    // The recording has no BellSoft advisories, but the scanner needs a database to match them.
    ecosystems: [
      ...array(recorded.get('ecosystems')).map((name) => string(name)),
      'BellSoft Hardened Containers',
    ],
    records: array(recorded.get('records')),
  }
}, 300_000)

beforeEach(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-findings-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
}, 60_000)

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

/** Tests that run the real scanner several times; each run takes up to a second on a busy host. */
const scannerTimeout = 60_000

function fixture(path: string): string {
  return fileURLToPath(new URL(`fixtures/${path}`, import.meta.url))
}

async function recordings(name: string): Promise<Recording[]> {
  return parseRecordings(parse(await readFile(fixture(`github/${name}`), 'utf8')))
}

/** A token connection answered from a recording, and every URL it requested. */
async function replayed(name: string): Promise<{ github: GitHub; requests: string[] }> {
  const replay = replayGitHub(await recordings(name), token)
  const requests: string[] = []
  const github = new GitHub({ auth: 'token', personalAccessToken: token }, async (input, init) => {
    requests.push(input instanceof Request ? input.url : String(input))
    return await replay(input, init)
  })
  return { github, requests }
}

/** The scanner matching offline against `records`, written below the test directory as `name`. */
async function against(
  name: string,
  records: readonly unknown[],
  ecosystems = advisories.ecosystems,
): Promise<OsvScanner> {
  const location = join(directory, name)
  await writeAdvisoryDatabase(location, records, ecosystems)
  return { ...scanner, advisoryDatabase: location }
}

/** Stores the public lockfiles and image SBOMs of the recordings, as a refresh does. */
async function storeInventories(): Promise<void> {
  const lockfiles = await replayed('lockfiles.json')
  await refreshLockfiles({ database, github: lockfiles.github, scanner }, lockfileRepositories)
  const latest = await replayed('refresh.json')
  await refreshLockfiles({ database, github: latest.github, scanner }, refreshed)
  const sboms = await replayed('image-sboms.json')
  await refreshImageInventories(database, sboms.github, [images])
}

/** osv-scanner run directly over files written at their paths, outside bomscan's own matching. */
async function directRun(
  matcher: OsvScanner,
  files: readonly { path: string; content: string }[],
  name: string,
): Promise<unknown> {
  const scan = join(directory, name)
  const paths = await Promise.all(
    files.map(async (file) => {
      const target = join(scan, file.path)
      await mkdir(dirname(target), { recursive: true })
      await writeFile(target, file.content)
      return target
    }),
  )
  const args = [
    'scan',
    'source',
    '--format',
    'json',
    '--all-packages',
    '--offline-vulnerabilities',
    ...paths.flatMap((path) => ['-L', path]),
  ]
  let stdout: string
  try {
    ;({ stdout } = await runProcess(matcher.path, args, {
      env: { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: matcher.advisoryDatabase ?? '' },
      maxBuffer: 256 * 1024 * 1024,
      timeout: 600_000,
    }))
  } catch (error) {
    // 1 means it found vulnerabilities.
    if (!(error instanceof ProcessError) || error.exitCode !== 1) {
      throw error
    }
    ;({ stdout } = error)
  }
  const output = fields(parse(stdout))
  return {
    results: array(output.get('results')).map((value) => {
      const result = fields(value)
      const path = string(fields(result.get('source')).get('path')).slice(scan.length + 1)
      return { packages: result.get('packages'), path }
    }),
  }
}

/** Maps each item in turn: matching writes through the one database connection. */
async function inOrder<T, R>(items: readonly T[], map: (item: T) => Promise<R>): Promise<R[]> {
  return await items.reduce<Promise<R[]>>(
    async (done, item) => [...(await done), await map(item)],
    Promise.resolve([]),
  )
}

function severity(score: string): string {
  const value = Number(score)
  return ratings.find(([floor]) => value >= floor)?.[1] ?? 'low'
}

/** GitHub's reviewed rating of a group's advisories, for a group without a score. */
function reviewed(item: ReadonlyMap<string, unknown>, group: ReadonlyMap<string, unknown>): string {
  const ids = new Set(array(group.get('ids')))
  const rating = array(item.get('vulnerabilities') ?? [])
    .map((record) => fields(record))
    .filter((record) => ids.has(record.get('id')))
    .map((record) => fields(record.get('database_specific') ?? {}).get('severity'))
    .find((value) => typeof value === 'string')
  const named: Readonly<Record<string, string>> = {
    CRITICAL: 'critical',
    HIGH: 'high',
    LOW: 'low',
    MEDIUM: 'medium',
    MODERATE: 'medium',
  }
  return typeof rating === 'string' ? (named[rating] ?? 'unknown') : 'unknown'
}

/**
 * The findings of a direct run read straight from its JSON: each group not marked unimportant, by
 * advisory, package and file, with the rating its max_severity has.
 */
function directFindings(output: unknown, location: (path: string) => string): Set<string> {
  const found = new Set<string>()
  for (const value of array(fields(output).get('results'))) {
    const result = fields(value)
    for (const entry of array(result.get('packages') ?? [])) {
      const item = fields(entry)
      const identity = fields(item.get('package'))
      for (const raw of array(item.get('groups') ?? [])) {
        const group = fields(raw)
        const analysis = Object.values(fields(group.get('experimental_analysis') ?? {}))
        if (
          analysis.length > 0 &&
          analysis.every((note) => fields(note).get('unimportant') === true)
        ) {
          continue
        }
        const [advisory] = array(group.get('ids'))
        const score = group.get('max_severity')
        found.add(
          [
            location(string(result.get('path'))),
            string(advisory),
            string(identity.get('ecosystem')),
            string(identity.get('name')),
            string(identity.get('version')),
            typeof score === 'string' && score !== '' ? severity(score) : reviewed(item, group),
          ].join(' '),
        )
      }
    }
  }
  return found
}

/** The stored findings in the same shape, one entry per location. */
function storedFindings(findings: readonly StoredFinding[]): Set<string> {
  return new Set(
    findings.flatMap((finding) =>
      finding.locations.map((location) =>
        [
          location.path,
          finding.advisory,
          finding.ecosystem,
          finding.name,
          finding.version,
          finding.severity,
        ].join(' '),
      ),
    ),
  )
}

/** The file of a recorded blob, as GitHub served it. */
function blobContent(recorded: readonly Recording[], sha: string): string {
  const blob = recorded.find((recording) => recording.request.url.endsWith(`/git/blobs/${sha}`))
  return Buffer.from(string(fields(blob?.response.body).get('content')), 'base64').toString('utf8')
}

it(
  'stores the findings a direct osv-scanner run gives for the same public lockfiles and SBOMs',
  async () => {
    await storeInventories()
    const matcher = await against('osv', advisories.records)
    const blobs = [...(await recordings('lockfiles.json')), ...(await recordings('refresh.json'))]
    const artifact = (await recordings('image-sboms.json')).find(
      (recording) => recording.request.identity === 'storage',
    )
    const embedded = array(fields(artifact?.response.body).get('images')).map((image) =>
      fields(image),
    )
    const repositories = [...lockfileRepositories, ...refreshed, images.repository]
    const states = await inOrder(
      repositories,
      async (repository) => await matchRepository(database, matcher, repository),
    )
    expect(states.map((state) => state.error)).toStrictEqual(repositories.map(() => null))
    const compared = await Promise.all(
      repositories.map(async (repository, index) => {
        // The direct run reads the files as GitHub served them, not as bomscan stored them.
        const lockfiles = (await storedLockfiles(database, repository)).flatMap((lockfile) =>
          lockfile.blobSha === null
            ? []
            : [
                {
                  content: blobContent(blobs, lockfile.blobSha),
                  path: `lockfiles/${lockfile.path}`,
                },
              ],
        )
        const sboms =
          repository === images.repository
            ? embedded.map((image, position) => ({
                content: JSON.stringify(image.get('sbom')),
                path: `images/${position}.cdx.json`,
              }))
            : []
        const direct = await directRun(matcher, [...lockfiles, ...sboms], `direct-${index}`)
        const { findings } = await repositoryFindings(database, repository)
        const expected = directFindings(direct, (path) => {
          const image = IMAGE_FILE.exec(path)?.groups?.['index']
          return image === undefined
            ? (LOCKFILE.exec(path)?.groups?.['path'] ?? path)
            : string(embedded[Number(image)]?.get('service'))
        })
        return { count: findings.length, expected, repository, stored: storedFindings(findings) }
      }),
    )
    for (const { expected, stored } of compared) {
      expect(stored).toStrictEqual(expected)
    }
    const totals = Object.fromEntries(compared.map((entry) => [entry.repository, entry.count]))
    expect(totals).toStrictEqual({
      'Visorian/bomscan': 302,
      'anomalyco/opentui': 72,
      'antfu-collective/ni': 41,
      'darkroomengineering/satus': 1,
      'elysiajs/elysia': 58,
      'junegunn/fzf': 3,
      'linxule/mcp-music-studio': 0,
      'vitejs/create-vite-app': 1,
    })
    // A package's scope comes from its lockfile: ni's pnpm-lock.yaml installs them only for development.
    const ni = await repositoryFindings(database, 'antfu-collective/ni')
    expect(
      new Set(
        ni.findings.flatMap((finding) =>
          finding.locations.map((location) => `${location.path} ${location.scope}`),
        ),
      ),
    ).toStrictEqual(new Set(['pnpm-lock.yaml dev']))
  },
  scannerTimeout,
)

it(
  'matches the images of a bomscan-sboms.json artifact and names the package OSV has no ecosystem for',
  async () => {
    const sboms = parse(await readFile(fixture('artifacts/bomscan-sboms.json'), 'utf8'))
    await saveInventory(database, images, parseArtifact(images.repository, 1, sboms))
    const state = await matchRepository(
      database,
      await against('all', advisories.records),
      images.repository,
    )
    expect(state.summary).toStrictEqual({
      findings: 7,
      images: 2,
      lockfiles: 0,
      packages: 175,
      unresolved: [
        {
          name: 'node',
          reason: 'OSV-Scanner gives it no ecosystem to match',
          service: 'node',
          version: '24.22.3',
        },
      ],
    })
    // Both images have zlib 1.3.2-r1. Alpine's advisory covers Alpine's package, not BellSoft's.
    const { findings } = await repositoryFindings(database, images.repository)
    expect(
      findings
        .filter((finding) => finding.name === 'zlib')
        .map((finding) => [
          finding.advisory,
          finding.ecosystem,
          finding.version,
          finding.locations.map((location) => location.path),
        ]),
    ).toStrictEqual([['ALPINE-CVE-2026-4738', 'Alpine:v3.24', '1.3.2-r1', ['node']]])
  },
  scannerTimeout,
)

it(
  'refreshes both inventories at once, and a second refresh downloads nothing but still re-matches',
  async () => {
    const { github, requests } = await replayed('refresh.json')
    const minimatch = 'GHSA-g3hv-75wg-m249'
    // The first refresh sees OSV before the minimatch advisory was published.
    const before = await against(
      'before',
      advisories.records.filter((record) => fields(record).get('id') !== minimatch),
    )
    const first = await refreshRepositories(database, github, before, refreshed)
    expect(
      first.collected.map((report) => [
        report.repository,
        report.lockfiles?.status,
        report.lockfiles?.lockfiles.map((lockfile) => `${lockfile.path} ${lockfile.status}`),
        report.images?.error,
      ]),
    ).toStrictEqual([
      [
        'darkroomengineering/satus',
        'refreshed',
        ['bun.lock stored'],
        'darkroomengineering/satus: no bomscan-sboms.json artifact on main',
      ],
      [
        'linxule/mcp-music-studio',
        'refreshed',
        ['bun.lock stored', 'worker/bun.lock stored'],
        'linxule/mcp-music-studio: no bomscan-sboms.json artifact on main',
      ],
    ])
    expect(first.matched.map((state) => [state.repository, state.summary?.findings])).toStrictEqual(
      [
        ['darkroomengineering/satus', 0],
        ['linxule/mcp-music-studio', 0],
      ],
    )
    const downloads = requests.filter((url) => BODY_DOWNLOAD.test(url)).length
    expect(downloads).toBeGreaterThan(0)

    requests.length = 0
    const after = await against('after', advisories.records)
    const second = await refreshRepositories(database, github, after, refreshed)
    // Only repository metadata, branch heads and the artifact listing of each: no tree, blob or
    // artifact body.
    expect(requests.filter((url) => BODY_DOWNLOAD.test(url))).toStrictEqual([])
    expect(requests).toHaveLength(6)
    expect(second.collected.map((report) => report.lockfiles?.status)).toStrictEqual([
      'unchanged',
      'unchanged',
    ])
    expect(
      second.matched.map((state) => [state.repository, state.summary?.findings]),
    ).toStrictEqual([
      ['darkroomengineering/satus', 1],
      ['linxule/mcp-music-studio', 0],
    ])

    // CI's `bun audit --ignore` marks the finding; mcp-music-studio's ignore matches nothing, since
    // OSV withdrew that braces advisory.
    const satus = await repositoryFindings(database, 'darkroomengineering/satus')
    expect(
      satus.findings.map((finding) => [
        finding.advisory,
        finding.name,
        finding.version,
        finding.locations,
        finding.ignored !== null,
      ]),
    ).toStrictEqual([
      [
        minimatch,
        'minimatch',
        '10.2.5',
        // As the workflow's comment says, the sanity peer of next-sanity installs it in production.
        [{ kind: 'lockfile', path: 'bun.lock', scope: 'runtime' }],
        true,
      ],
    ])
    expect(satus.ignores.map((ignore) => [ignore.advisory, ignore.matched])).toStrictEqual([
      [minimatch, true],
    ])
    const music = await repositoryFindings(database, 'linxule/mcp-music-studio')
    expect(music.ignores.map((ignore) => [ignore.advisory, ignore.matched])).toStrictEqual([
      ['GHSA-vfj7-8cjw-p6xm', false],
    ])
    expect(music.ignores[0]?.reason).toContain('braces <=3.0.3')
  },
  scannerTimeout,
)

it(
  'keeps the last findings and reports the error when the scanner is missing or fails',
  async () => {
    const latest = await replayed('refresh.json')
    await refreshLockfiles({ database, github: latest.github, scanner }, refreshed)
    const matched = await matchRepository(
      database,
      await against('osv', advisories.records),
      'darkroomengineering/satus',
    )
    const kept = await repositoryFindings(database, 'darkroomengineering/satus')
    expect(kept.findings).toHaveLength(1)

    const missing = await matchRepository(
      database,
      { path: join(directory, 'osv-scanner') },
      'darkroomengineering/satus',
    )
    expect(missing.error).toContain('ENOENT')
    expect(missing.matchedAt).toBe(matched.matchedAt)
    // An empty database directory makes the scanner itself fail.
    await mkdir(join(directory, 'empty'))
    const failing = await matchRepository(
      database,
      { ...scanner, advisoryDatabase: join(directory, 'empty') },
      'darkroomengineering/satus',
    )
    expect(failing.error).toContain('no offline version of the OSV database is available')
    expect(failing.matchedAt).toBe(matched.matchedAt)
    expect(failing.summary).toStrictEqual(matched.summary)
    expect(
      (await repositoryFindings(database, 'darkroomengineering/satus')).findings,
    ).toStrictEqual(kept.findings)

    // A refresh whose scanner can't be provided matches nothing and says why.
    const report = await refresh(
      {
        database,
        scanner: async () => await provideOsvScanner(directory, join(directory, 'osv-scanner')),
        settings: {
          configured: () => false,
          publicToken: () => {
            throw new Error('not connected')
          },
          connection: () => {
            throw new Error('not connected')
          },
          selection: () => ({ owners: [], repositories: refreshed }),
        },
      },
      'api',
    )
    expect(report.problem).toBe('GitHub is not connected.')
    expect(
      report.matched.map((state) => [
        state.repository,
        state.error?.slice(0, state.error.indexOf(':')),
      ]),
    ).toStrictEqual([
      ['darkroomengineering/satus', 'osv-scanner is unavailable'],
      ['linxule/mcp-music-studio', 'osv-scanner is unavailable'],
    ])
    expect(
      (await repositoryFindings(database, 'darkroomengineering/satus')).findings,
    ).toStrictEqual(kept.findings)
  },
  scannerTimeout,
)

it(
  'normalizes raw computed CycloneDX SBOMs (including nested components) for OSV-Scanner matching and remediation',
  async () => {
    const repository = 'example/computed-osv'
    const rawSbom = {
      bomFormat: 'CycloneDX',
      components: [
        {
          'bom-ref': 'pkg:golang/stdlib@1.27.3',
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.27.3',
          type: 'library',
          version: 'go1.27.3',
        },
        {
          'bom-ref': 'pkg:golang/stdlib@go1.25.4',
          evidence: { occurrences: [{ location: '/usr/local/bin/app' }] },
          name: 'stdlib',
          properties: [{ name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' }],
          purl: 'pkg:golang/stdlib@go1.25.4',
          type: 'library',
          version: 'go1.25.4',
        },
        {
          'bom-ref': 'pkg:npm/wrapper@1.0.0',
          components: [
            {
              'bom-ref': 'pkg:golang/stdlib@1.27.3#nested',
              name: 'stdlib',
              purl: 'pkg:golang/stdlib@1.27.3',
              type: 'library',
              version: 'go1.27.3',
            },
            {
              'bom-ref': 'pkg:deb/debian/libssl3t64@3.5.1-1+deb13u1',
              name: 'libssl3t64',
              purl: 'pkg:deb/debian/libssl3t64@3.5.1-1%2Bdeb13u1?arch=amd64&distro=debian-13.2&upstream=openssl',
              type: 'library',
              version: '3.5.1-1+deb13u1',
            },
          ],
          name: 'wrapper',
          purl: 'pkg:npm/wrapper@1.0.0',
          type: 'library',
          version: '1.0.0',
        },
        {
          'bom-ref': 'pkg:deb/debian/libfoo1@1:2.0-1+b1',
          name: 'libfoo1',
          purl: 'pkg:deb/debian/libfoo1@1%3A2.0-1%2Bb1?arch=amd64&distro=debian-13.2&upstream=foo%401%3A2.0-1',
          type: 'library',
          version: '1:2.0-1+b1',
        },
        {
          'bom-ref': 'pkg:deb/ubuntu/libbar1@2.0-1ubuntu1',
          name: 'libbar1',
          purl: 'pkg:deb/ubuntu/libbar1@2.0-1ubuntu1?arch=amd64&distro=ubuntu-24.04&upstream=bar',
          type: 'library',
          version: '2.0-1ubuntu1',
        },
      ],
      specVersion: '1.6',
      version: 1,
    }
    const syntheticAdvisories = [
      {
        affected: [
          {
            package: { ecosystem: 'Go', name: 'stdlib' },
            ranges: [{ events: [{ introduced: '0' }, { fixed: '1.22.0' }], type: 'SEMVER' }],
          },
        ],
        database_specific: { severity: 'HIGH' },
        id: 'GO-2024-0001',
        summary: 'Historical Go stdlib advisory that must not match go1.27.3 or go1.25.4',
      },
      {
        affected: [
          {
            package: { ecosystem: 'Go', name: 'stdlib' },
            ranges: [{ events: [{ introduced: '1.25.0' }, { fixed: '1.25.5' }], type: 'SEMVER' }],
          },
        ],
        database_specific: { severity: 'MEDIUM' },
        id: 'GO-2025-0002',
        summary: 'Go 1.25 stdlib advisory that must match go1.25.4 and keep its binary path',
      },
      {
        affected: [
          {
            package: { ecosystem: 'Debian:13', name: 'openssl' },
            ranges: [
              { events: [{ introduced: '0' }, { fixed: '3.5.1-1+deb13u2' }], type: 'ECOSYSTEM' },
            ],
          },
        ],
        database_specific: { severity: 'HIGH' },
        id: 'DEBIAN-CVE-2026-0001',
        summary: 'Debian 13 openssl source package advisory',
      },
      {
        affected: [
          {
            package: { ecosystem: 'Debian:13', name: 'foo' },
            ranges: [{ events: [{ introduced: '0' }, { fixed: '1:2.0-1+b1' }], type: 'ECOSYSTEM' }],
          },
        ],
        database_specific: { severity: 'MEDIUM' },
        id: 'DEBIAN-CVE-2026-0002',
        summary: 'Debian 13 foo source version advisory',
      },
      {
        affected: [
          {
            package: { ecosystem: 'Ubuntu:24.04:LTS', name: 'bar' },
            ranges: [
              { events: [{ introduced: '0' }, { fixed: '2.0-1ubuntu2' }], type: 'ECOSYSTEM' },
            ],
          },
        ],
        database_specific: { severity: 'LOW' },
        id: 'UBUNTU-CVE-2026-0003',
        summary: 'Ubuntu 24.04 bar source package advisory',
      },
    ]

    const matcher = await against('computed-osv-db', syntheticAdvisories, [
      'Go',
      'Debian',
      'Ubuntu',
      'npm',
    ])

    // Without normalization, osv-scanner produces false positives on `go1.27.3` (including nested)
    // and misses the Debian/Ubuntu advisories as well as `GO-2025-0002` on `go1.25.4`.
    const unnormalizedDirect = await directRun(
      matcher,
      [{ content: JSON.stringify(rawSbom), path: 'images/0.cdx.json' }],
      'direct-raw-computed',
    )
    expect(directFindings(unnormalizedDirect, () => 'app')).toStrictEqual(
      new Set([
        'app GO-2024-0001 Go stdlib go1.25.4 high',
        'app GO-2024-0001 Go stdlib go1.27.3 high',
      ]),
    )

    await saveBuilt(database, repository, 'a'.repeat(40), null, [])
    await saveInventory(
      database,
      { branch: 'main', repository },
      {
        artifactId: null,
        build: { runId: null, runUrl: null, sha: 'a'.repeat(40) },
        contract: COMPUTED,
        images: [
          {
            components: components(rawSbom.components),
            coverage: null,
            digest: null,
            provenance: null,
            reference: 'Dockerfile@aaaaaaaaaaaa',
            sbom: rawSbom,
            service: 'app',
            source: 'engine',
          },
        ],
        scannedAt: Date.now(),
      },
    )

    const state = await matchRepository(database, matcher, repository)
    expect(state.error).toBeNull()
    const { findings } = await repositoryFindings(database, repository)
    expect(
      findings.map((finding) => [
        finding.advisory,
        finding.ecosystem,
        finding.name,
        finding.version,
      ]),
    ).toStrictEqual([
      ['DEBIAN-CVE-2026-0002', 'Debian:13', 'foo', '1:2.0-1'],
      ['DEBIAN-CVE-2026-0001', 'Debian:13', 'openssl', '3.5.1-1+deb13u1'],
      ['GO-2025-0002', 'Go', 'stdlib', '1.25.4'],
      ['UBUNTU-CVE-2026-0003', 'Ubuntu:24.04:LTS', 'bar', '2.0-1ubuntu1'],
    ])

    // Remediation keeps the binary occurrence path even when the stored computed component's purl
    // used the `go`-prefixed form `pkg:golang/stdlib@go1.25.4`.
    const feed = await findingsFeed(database, {
      owners: [],
      repositories: [repository.toLowerCase()],
    })
    const stdlibFinding = feed.findings.find((finding) => finding.advisory === 'GO-2025-0002')
    expect(stdlibFinding?.remediation.state).toBe('bundled')
    expect(stdlibFinding?.remediation.steps[0]?.summary).toContain('/usr/local/bin/app')
  },
  scannerTimeout,
)

it(
  'matches pkg:generic/node image runtimes against Node.js advisories, keeps other generic packages unresolved, and preserves findings on feed failure',
  async () => {
    const repository = 'example/node-runtime'
    const cve2026 = parseMitreCve({
      containers: {
        cna: {
          affected: [
            {
              defaultStatus: 'unaffected',
              product: 'node',
              vendor: 'nodejs',
              versions: [{ lessThan: '26.15.1', status: 'affected', version: '26.0.0' }],
            },
          ],
          metrics: [{ cvssV3_0: { baseScore: 9.8, baseSeverity: 'CRITICAL', version: '3.0' } }],
          title: 'Node.js JSON.parse() memory corruption',
        },
      },
      cveMetadata: { cveId: 'CVE-2026-143945', state: 'PUBLISHED' },
    })
    if (cve2026 === null) {
      throw new Error('Expected CVE-2026-143945 fixture to parse.')
    }
    const sbom = {
      bomFormat: 'CycloneDX',
      components: [
        {
          'bom-ref': 'pkg:generic/node@26.15.0',
          evidence: { occurrences: [{ location: '/usr/local/bin/node' }] },
          name: 'custom-node-runtime',
          properties: [{ name: 'syft:package:foundBy', value: 'binary-classifier-cataloger' }],
          purl: 'pkg:generic/node@26.15.0',
          type: 'application',
          version: '26.15.0',
        },
        {
          'bom-ref': 'pkg:generic/unrelated-node@26.15.0',
          name: 'node',
          purl: 'pkg:generic/unrelated-node@26.15.0',
          type: 'application',
          version: '26.15.0',
        },
        {
          'bom-ref': 'pkg:generic/bun@1.4.5',
          name: 'bun',
          purl: 'pkg:generic/bun@1.4.5',
          type: 'application',
          version: '1.4.5',
        },
      ],
      specVersion: '1.6',
      version: 1,
    }
    await saveInventory(
      database,
      { branch: 'main', repository },
      {
        artifactId: null,
        build: { runId: null, runUrl: null, sha: 'b'.repeat(40) },
        contract: COMPUTED,
        images: [
          {
            components: components(sbom.components),
            coverage: null,
            digest: null,
            provenance: null,
            reference: 'Dockerfile@bbbbbbbbbbbb',
            sbom,
            service: 'azureargus',
            source: 'engine',
          },
        ],
        scannedAt: Date.now(),
      },
    )
    const baseMatcher = await against('node-runtime-db', [], ['npm'])
    const matched = await matchRepository(
      database,
      { ...baseMatcher, nodeAdvisories: async () => await Promise.resolve([cve2026]) },
      repository,
    )
    expect(matched.error).toBeNull()
    expect(matched.summary).toMatchObject({
      findings: 1,
      images: 1,
      unresolved: [
        {
          name: 'node',
          reason: 'OSV-Scanner gives it no ecosystem to match',
          service: 'azureargus',
          version: '26.15.0',
        },
        {
          name: 'bun',
          reason: 'OSV-Scanner gives it no ecosystem to match',
          service: 'azureargus',
          version: '1.4.5',
        },
      ],
    })

    const feed = await findingsFeed(database, {
      owners: [],
      repositories: [repository.toLowerCase()],
    })
    const nodeFinding = feed.findings.find((finding) => finding.advisory === 'CVE-2026-143945')
    expect(nodeFinding).toMatchObject({
      advisory: 'CVE-2026-143945',
      cves: ['CVE-2026-143945'],
      ecosystem: 'Node.js',
      fixed: ['26.15.1'],
      name: 'node',
      purl: 'pkg:generic/node@26.15.0',
      remediation: {
        state: 'image',
        steps: [expect.objectContaining({ state: 'image', target: '26.15.1' })],
      },
      severity: 'critical',
      soleFix: '26.15.1',
      url: 'https://www.cve.org/CVERecord?id=CVE-2026-143945',
      version: '26.15.0',
    })

    // Package Search applies SemVer ranges to Node.js runtimes and surfaces matched advisories.
    const search = await searchInventories(database, [repository], 'node >=26.0.0 <26.15.1')
    expect(search.hits).toStrictEqual([
      expect.objectContaining({
        ecosystem: 'Node.js',
        kind: 'image',
        name: 'node',
        path: 'azureargus',
        versions: [{ advisories: ['CVE-2026-143945'], scope: null, version: '26.15.0' }],
      }),
    ])

    // If the Node.js advisory feed fails, previous findings stay and the error is recorded.
    const failed = await matchRepository(
      database,
      {
        ...baseMatcher,
        nodeAdvisories: async () => await Promise.reject(new Error('OpenJS CNA feed unavailable')),
      },
      repository,
    )
    expect(failed.error).toContain('OpenJS CNA feed unavailable')
    expect(failed.matchedAt).toBe(matched.matchedAt)
    expect((await repositoryFindings(database, repository)).findings).toHaveLength(1)
  },
  scannerTimeout,
)
