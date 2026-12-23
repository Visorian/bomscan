import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, rm } from 'node:fs/promises'
import { join, posix } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterAll, beforeAll, expect, it } from 'vitest'

import { firstFix, fixedIn } from '../packages/matching/src/fixed-versions.ts'
import type { FeedFinding, FindingsFeed } from '../shared/findings-model.ts'
import { parseFindingsFeed } from '../shared/findings-model.ts'
import { array, fields, parse, string } from '../shared/json.ts'
import type { RemediationStep } from '../shared/remediation-model.ts'
import { fixState } from '../src/utils/findings-filters.ts'
import { branchFix, branchLockfiles } from './branch-fixes.ts'
import { auditLockfile, provideBun } from './bun-audit.ts'
import { auditRepository } from './bun-audits.ts'
import { openDatabase } from './database.ts'
import { findingsFeed } from './findings-feed.ts'
import { matchRepository } from './findings.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import { parseArtifact } from './image-artifacts.ts'
import { saveInventory } from './image-inventory.ts'
import { lockfilePackages, recordBuiltCommit, refreshLockfiles } from './lockfile-collector.ts'
import {
  blobText,
  contentPackages,
  lockfileContext,
  repositorySnapshots,
  saveBuilt,
  saveContent,
  saveRepositoryState,
  saveSnapshot,
} from './lockfile-store.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { refreshRepositories } from './refresh.ts'
import { saveAudit, storedAudits } from './remediation-store.ts'
import { remediationContext, remediationOf } from './remediation.ts'

/*
 * Remediation over recorded public inputs: lockfiles, the satus refresh and
 * diagram-canvas-skill, which calls the shared bun security fixes workflow, example-nuxt, whose
 * nuxt advisories only OSV lists, with the plans Bun
 * 1.4.4 made for their bun.lock files from only the files bomscan stores beside them
 * (`fixtures/bun/audits.json`). elysia also gets the node and hardened-base image artifact and an
 * older scanned build, as in the feed test, so image and fixed-on-branch states occur. The miniflux and
 * verdaccio release images of fixtures/inventory/ bring SBOMs that say where each package came
 * from, with the lockfile of the commit each was built from as that commit's branch state.
 */
const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const elysia = 'elysiajs/elysia'
const satus = 'darkroomengineering/satus'
const canvas = 'Visorian/diagram-canvas-skill'
const nuxt = 'UQBITZ/example-nuxt'
const releases = [
  { build: 'faecfa2fac61a91f4f69550bb1afd506c4b51749', lockfile: 'go.mod', name: 'miniflux' },
  { build: '695ea34d1dbd13c5f82cfca9a438b2bafe06e62f', lockfile: 'yarn.lock', name: 'verdaccio' },
] as const
const miniflux = 'miniflux/v2'
const verdaccio = 'verdaccio/verdaccio'
const viteApp = 'vitejs/create-vite-app'
const lockfileRepositories = [
  'antfu-collective/ni',
  elysia,
  'junegunn/fzf',
  'anomalyco/opentui',
  viteApp,
]
/** States without a supported fix, which explain why instead of giving a command. */
const EXPLAINED: ReadonlySet<string> = new Set(['no-fix', 'unknown', 'image', 'bundled'])
const SECURITY_HEAD = '037b0a1adcc92cdff3420994994750fe067588c7'
const YARN = /^yarn up --recursive \S+$/u
const GO = /^go get \S+@v\S+ && go mod tidy$/u
const CARGO = /^cd packages\/rust && cargo update --package \S+@\S+ --precise \S+$/u
const UNCHECKED = /isn't checked|Build with Go/u
const DROPPED = /dropped elysia 1\.4\.9 from bun\.lock.*Whether a newer build .* is unknown/u
const MISSING_WORKSPACE = /bun audit fix failed: .*packages\/core.*not on disk/u

let directory = ''
let database: Database
let feed: FindingsFeed
/** The GitHub paths diagram-canvas-skill's second refresh requested. */
let secondRefresh: string[] = []
/** The recorded plans, read independently of bomscan's parser. */
let recorded: {
  readonly repository: string
  readonly path: string
  readonly blobSha: string
  readonly ranAt: number
  readonly plan: unknown
  readonly advisories: unknown
}[] = []

function fixture(path: string): string {
  return fileURLToPath(new URL(`fixtures/${path}`, import.meta.url))
}

async function recordings(name: string): Promise<ReturnType<typeof parseRecordings>> {
  return parseRecordings(parse(await readFile(fixture(`github/${name}`), 'utf8')))
}

async function replayed(name: string, seen?: string[]): Promise<GitHub> {
  const replay = replayGitHub(await recordings(name), token)
  return new GitHub({ auth: 'token', personalAccessToken: token }, async (input, init) => {
    seen?.push(new URL(input instanceof Request ? input.url : String(input)).pathname)
    return await replay(input, init)
  })
}

async function offlineScanner(advisories: string, name: string): Promise<OsvScanner> {
  const provided = await provideOsvScanner(join(root, '.data', 'tools'))
  const data = fields(parse(await readFile(fixture(`osv/${advisories}`), 'utf8')))
  await writeAdvisoryDatabase(
    join(directory, name),
    array(data.get('records')),
    array(data.get('ecosystems')).map((ecosystem) => string(ecosystem)),
  )
  return { ...provided, advisoryDatabase: join(directory, name) }
}

async function inOrder<T>(items: readonly T[], run: (item: T) => Promise<unknown>): Promise<void> {
  await items.reduce<Promise<unknown>>(async (done, item) => {
    await done
    return await run(item)
  }, Promise.resolve())
}

/** A release image of fixtures/inventory/ and the lockfile its build commit had. */
async function storeRelease(
  release: (typeof releases)[number],
  scanner: OsvScanner,
): Promise<void> {
  const repository = release.name === 'miniflux' ? miniflux : verdaccio
  const content = await readFile(
    fixture(`inventory/${release.name}/build/${release.lockfile}.fixture`),
    'utf8',
  )
  const body = Buffer.from(content)
  const blobSha = createHash('sha1').update(`blob ${body.length}\0`).update(body).digest('hex')
  const packages = await lockfilePackages(scanner, release.lockfile, content)
  await saveContent(database, blobSha, release.lockfile, content, packages)
  const commit = release.build
  await saveRepositoryState(database, {
    branch: 'main',
    commit,
    repository,
    tree: null,
    treeProblem: null,
  })
  await saveSnapshot(
    database,
    repository,
    release.lockfile,
    commit,
    { blobSha, problem: null },
    null,
  )
  await saveBuilt(database, repository, commit, null, [
    { inventory: { blobSha, problem: null }, path: release.lockfile },
  ])
  const sboms = parse(
    await readFile(fixture(`inventory/${release.name}/bomscan-sboms.json`), 'utf8'),
  )
  await saveInventory(database, { branch: 'main', repository }, parseArtifact(repository, 1, sboms))
}

async function saveRecorded(entries: typeof recorded): Promise<void> {
  await inOrder(entries, async (entry) => {
    await saveAudit(database, entry.repository, {
      blobSha: entry.blobSha,
      bunVersion: '1.4.4',
      error: null,
      output: { advisories: JSON.stringify(entry.advisories), plan: JSON.stringify(entry.plan) },
      path: entry.path,
      ranAt: entry.ranAt,
    })
  })
}

beforeAll(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-remediation-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
  const scanner = await offlineScanner('advisories.json', 'osv')
  const remediationScanner = await offlineScanner('remediation-advisories.json', 'osv-remediation')

  // The refresh itself reads the security fix branch; the second finds it unchanged. Both run
  // first, since a refresh matches every stored repository against its own advisories.
  await refreshRepositories(database, await replayed('remediation.json'), remediationScanner, [
    canvas,
    nuxt,
  ])
  const seen: string[] = []
  await refreshRepositories(
    database,
    await replayed('remediation.json', seen),
    remediationScanner,
    [canvas],
  )
  secondRefresh = seen
  await refreshLockfiles(
    { database, github: await replayed('lockfiles.json', []), scanner },
    lockfileRepositories,
  )
  await recordBuiltCommit(
    { database, github: await replayed('older-build.json'), scanner },
    elysia,
    '2402d0c4334fe6436d14d6e06949e71c10aafc25',
  )
  await refreshLockfiles({ database, github: await replayed('refresh.json'), scanner }, [satus])
  const sboms = parse(await readFile(fixture('artifacts/bomscan-sboms.json'), 'utf8'))
  // create-vite-app gets the same artifact, with its branch's yarn.lock as the scanned build, since
  // elysia's build has a bun.lockb bomscan can't read: its image packages come from the image alone.
  const viteLockfiles = [...(await repositorySnapshots(database, viteApp)).values()]
  await saveBuilt(
    database,
    viteApp,
    viteLockfiles[0]?.commit ?? '',
    null,
    viteLockfiles.flatMap((snapshot) =>
      snapshot.blobSha === null
        ? []
        : [{ inventory: { blobSha: snapshot.blobSha, problem: null }, path: snapshot.path }],
    ),
  )
  await inOrder([elysia, viteApp], async (repository) => {
    await saveInventory(
      database,
      { branch: 'main', repository },
      parseArtifact(repository, 1, sboms),
    )
  })
  await inOrder(releases, async (release) => {
    await storeRelease(release, scanner)
  })
  await inOrder(
    [...lockfileRepositories, satus, miniflux, verdaccio],
    async (repository) => await matchRepository(database, scanner, repository),
  )

  const audits = fields(parse(await readFile(fixture('bun/audits.json'), 'utf8')))
  recorded = array(audits.get('audits')).map((value) => {
    const entry = fields(value)
    return {
      advisories: entry.get('advisories'),
      blobSha: string(entry.get('blobSha')),
      path: string(entry.get('path')),
      plan: entry.get('plan'),
      ranAt: Number(entry.get('ranAt')),
      repository: string(entry.get('repository')),
    }
  })
  await saveRecorded(recorded)
  const selection = {
    owners: [],
    repositories: [...lockfileRepositories, satus, canvas, nuxt, miniflux, verdaccio],
  }
  feed = parseFindingsFeed(parse(JSON.stringify(await findingsFeed(database, selection))))
}, 600_000)

afterAll(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

function find(repository: string, name: string, version: string): FeedFinding[] {
  return feed.findings.filter(
    (finding) =>
      finding.repository === repository && finding.name === name && finding.version === version,
  )
}

function stepIn(finding: FeedFinding | undefined, lockfile: string | null): RemediationStep {
  const found = finding?.remediation.steps.find((entry) => entry.lockfile === lockfile)
  if (found === undefined) {
    throw new Error(`No step for ${lockfile ?? 'the image'}.`)
  }
  return found
}

/** The GHSA ids `bun audit --json` listed for a package, from the recording itself. */
function npmKnows(repository: string, path: string, name: string): Set<string> {
  const entry = recorded.find((audit) => audit.repository === repository && audit.path === path)
  const listed = array(fields(entry?.advisories).get(name) ?? [])
  return new Set(
    listed.map((advisory) => String(fields(advisory).get('url')).split('/').at(-1) ?? ''),
  )
}

/** What a step lacks for its state, as messages; empty when it has what it needs. */
function lacking(finding: FeedFinding, entry: RemediationStep): string[] {
  const at = `${finding.key} ${entry.lockfile ?? 'image'} ${entry.state}`
  const problems = entry.summary === '' ? [`${at}: no summary`] : []
  if (entry.state === 'fixable' && !(entry.command ?? '').endsWith('bun audit fix')) {
    problems.push(`${at}: no bun audit fix command`)
  }
  if (entry.state === 'blocked') {
    const target = `${finding.name}@${finding.version}`
    if (entry.chains.length === 0) {
      problems.push(`${at}: no chain`)
    }
    if (
      entry.chains.some(
        (chain) => chain.at(-1) !== target || !(chain[0] ?? '').endsWith('package.json'),
      )
    ) {
      problems.push(`${at}: a chain doesn't run from a manifest to the package`)
    }
  }
  const explained = EXPLAINED.has(entry.state)
  if (explained && (entry.command !== null || entry.snippet !== null)) {
    problems.push(`${at}: a command without a supported fix`)
  }
  return problems
}

it('gives every finding one primary state, with a command or snippet only where one is supported', () => {
  expect(feed.findings.length).toBeGreaterThan(150)
  // The primary state is one of the finding's own steps.
  expect(
    feed.findings.filter(
      (finding) =>
        !finding.remediation.steps.some((entry) => entry.state === finding.remediation.state),
    ),
  ).toStrictEqual([])
  expect(
    feed.findings.flatMap((finding) =>
      finding.remediation.steps.flatMap((entry) => lacking(finding, entry)),
    ),
  ).toStrictEqual([])
  const states = new Set(feed.findings.map((finding) => finding.remediation.state))
  expect([...states].toSorted()).toStrictEqual(
    [
      'blocked',
      'bundled',
      'fix-published',
      'fixable',
      'image',
      'no-fix',
      'security-branch',
      'unknown',
    ].toSorted(),
  )
})

it("follows Bun's plan for a fixable bun.lock finding", () => {
  for (const finding of find(elysia, 'fflate', '0.8.2')) {
    const planned = stepIn(finding, 'bun.lock')
    expect(planned).toMatchObject({
      command: 'bun audit fix',
      source: 'bun audit fix 1.4.4',
      state: 'fixable',
      target: '0.8.3',
    })
    expect(finding.remediation.workflow).toContain("doesn't call the shared bun-security-fixes")
  }
  expect(find(elysia, 'fflate', '0.8.2').length).toBeGreaterThan(0)
})

it('names the chain and the supported action for a blocked bun.lock finding', () => {
  const [fileType] = find(elysia, 'file-type', '20.5.0')
  // package.json's own range keeps the fix out; --latest raises it.
  expect(stepIn(fileType, 'bun.lock')).toMatchObject({
    chains: [['package.json', 'file-type@20.5.0']],
    command: 'bun audit fix --latest',
    state: 'blocked',
    target: '21.3.2',
  })

  const [minimatch] = find(elysia, 'minimatch', '9.0.5')
  const blocked = stepIn(minimatch, 'bun.lock')
  expect(blocked.state).toBe('blocked')
  expect(blocked.command).toBeNull()
  expect(parse(blocked.snippet ?? '')).toStrictEqual({
    overrides: {
      '@typescript-eslint/typescript-estree': { minimatch: '11.0.1' },
      'eslint-plugin-sonarjs': { minimatch: '11.0.1' },
    },
  })
  // Each chain runs from a manifest through one of Bun's blockers to the package.
  expect(blocked.chains.map((chain) => chain.at(-2))).toStrictEqual([
    '@typescript-eslint/typescript-estree@8.48.0',
    'eslint-plugin-sonarjs@3.0.5',
  ])

  // A workspace lockfile below the root runs its command from its own directory.
  const [zod] = find('anomalyco/opentui', 'zod', '3.25.76')
  expect(stepIn(zod, 'packages/solid/examples/.plugin/bun.lock').state).toBe('blocked')
})

it("keeps an advisory npm's data doesn't list unknown instead of taking Bun's plan for it", () => {
  const uncovered = feed.findings.flatMap((finding) =>
    finding.locations
      .filter((place) => posix.basename(place.path) === 'bun.lock')
      .filter((place) => {
        const known = npmKnows(finding.repository, place.path, finding.name)
        return ![finding.advisory, ...finding.ids].some((id) => known.has(id))
      })
      .map((place) => stepIn(finding, place.path)),
  )
  // example-nuxt's nuxt 4.6.4: OSV keeps nuxt's 3.x range open, GitHub's advisories don't.
  expect(uncovered.length).toBeGreaterThanOrEqual(4)
  for (const entry of uncovered) {
    expect(entry.state).toBe('unknown')
    expect(entry.summary).toContain("npm's advisory data")
  }
})

it('shows the security-fixes/bun branch where it already drops the version', async () => {
  // The recording holds the default branch's bun.lock and the branch's.
  const [main, branch] = (await recordings('remediation.json'))
    .filter((exchange) => exchange.request.url.includes('/git/blobs/'))
    .map((exchange) =>
      Buffer.from(string(fields(exchange.response.body).get('content')), 'base64').toString(),
    )
    .filter((text) => text.includes('"lockfileVersion"'))
  const findings = feed.findings.filter((finding) => finding.repository === canvas)
  expect(findings.length).toBeGreaterThan(0)
  const dropped = (finding: FeedFinding): boolean => {
    const spec = `"${finding.name}@${finding.version}"`
    return main?.includes(spec) === true && branch?.includes(spec) === false
  }
  expect(
    findings.map((finding) => [
      finding.key,
      stepIn(finding, 'bun.lock').state === 'security-branch',
    ]),
  ).toStrictEqual(findings.map((finding) => [finding.key, dropped(finding)]))
  expect(findings.some((finding) => dropped(finding))).toBe(true)
  for (const finding of findings.filter((entry) => dropped(entry))) {
    expect(stepIn(finding, 'bun.lock')).toMatchObject({
      branch: { commit: SECURITY_HEAD, label: 'security-fixes/bun' },
      command: 'bun audit fix',
    })
  }
  expect(new Set(findings.map((finding) => finding.remediation.workflow))).toStrictEqual(
    new Set([
      'The repository calls the shared bun-security-fixes workflow; security-fixes/bun is at 037b0a1.',
    ]),
  )
  // A branch that didn't move is not read again.
  expect(secondRefresh.filter((path) => path.includes('/git/'))).toStrictEqual([])
  expect(secondRefresh).toContain(`/repos/${canvas}/branches/security-fixes%2Fbun`)
})

it('gives other lockfiles the ecosystem command and keeps the range unchecked', () => {
  const byFile = new Map<string, RemediationStep>()
  for (const finding of feed.findings) {
    for (const entry of finding.remediation.steps) {
      if (entry.state === 'fix-published' && entry.lockfile !== null) {
        byFile.set(posix.basename(entry.lockfile), entry)
      }
    }
  }
  expect(byFile.get('pnpm-lock.yaml')?.command).toBe('pnpm audit --fix && pnpm install')
  expect(byFile.get('yarn.lock')?.command).toMatch(YARN)
  expect(byFile.get('go.mod')?.command).toMatch(GO)
  expect(byFile.get('Cargo.lock')?.command).toMatch(CARGO)
  for (const entry of byFile.values()) {
    expect(entry.source).toBe('OSV')
    expect(entry.summary).toMatch(UNCHECKED)
  }
})

it('gives an image-shipped package its lockfile command where the lockfile has a supported fix', () => {
  const shippedAndDeclared = feed.findings.filter(
    (finding) =>
      finding.locations.some((place) => place.kind === 'image') &&
      finding.locations.some((place) => place.kind === 'lockfile'),
  )
  const supported = shippedAndDeclared.filter(
    (finding) => !EXPLAINED.has(finding.remediation.state),
  )
  expect(supported.length).toBeGreaterThan(0)
  const withoutAction = supported.filter((finding) => {
    const primary = finding.remediation.steps.find(
      (entry) => entry.state === finding.remediation.state,
    )
    return (primary?.lockfile ?? null) === null || (primary?.command ?? primary?.snippet) === null
  })
  expect(withoutAction.map((finding) => finding.key)).toStrictEqual([])
})

it('names the fixed version of an image package and what the branch dropped since the build', () => {
  const imageOnly = feed.findings.filter((finding) =>
    finding.locations.every((place) => place.kind === 'image'),
  )
  const alpine = imageOnly.find((finding) => finding.ecosystem.startsWith('Alpine'))
  expect(alpine?.remediation.steps).toHaveLength(1)
  expect(['image', 'no-fix']).toContain(alpine?.remediation.state)
  expect(stepIn(alpine, null).summary).toContain('The image brings it')
})

function imageFindings(repository: string, name: string): FeedFinding[] {
  return feed.findings.filter(
    (finding) =>
      finding.repository === repository &&
      finding.name === name &&
      finding.locations.every((place) => place.kind === 'image'),
  )
}

it('tells a package a binary in the image bundles from an OS or base image package', () => {
  // miniflux's binary bundles Go modules and the standard library; its SBOM names the binary.
  const bundled = [
    ...imageFindings(miniflux, 'golang.org/x/crypto'),
    ...imageFindings(miniflux, 'stdlib'),
  ]
  expect(bundled.map((finding) => finding.name).toSorted()).toStrictEqual([
    'golang.org/x/crypto',
    'stdlib',
  ])
  for (const finding of bundled) {
    const placed = stepIn(finding, null)
    expect(placed).toMatchObject({ command: null, snippet: null, state: 'bundled' })
    expect(placed.summary).toContain(`${placed.target ?? ''} or newer`)
    expect(placed.summary).toContain('The SBOM finds it in /usr/bin/miniflux.')
    expect(placed.summary).not.toContain('base image')
  }
  expect(stepIn(imageFindings(miniflux, 'stdlib')[0], null).summary).toContain('built with Go')

  // Alpine's own packages, and the npm the node base image installs, stay OS or base image ones.
  const base = [
    ...imageFindings(miniflux, 'zlib'),
    ...imageFindings(verdaccio, 'zlib'),
    ...imageFindings(verdaccio, 'glob'),
    ...imageFindings(verdaccio, 'minimatch'),
  ]
  expect(base).toHaveLength(4)
  const npmBase = base.filter((finding) => finding.ecosystem === 'npm')
  expect(npmBase.map((finding) => stepIn(finding, null).state)).toStrictEqual(['image', 'image'])
  // bomscan can't order Alpine versions, but OSV's range for zlib ends at its one fix.
  for (const finding of base.filter((entry) => entry.ecosystem.startsWith('Alpine'))) {
    const placed = stepIn(finding, null)
    expect(finding.soleFix).not.toBeNull()
    expect(placed).toMatchObject({ command: null, state: 'image', target: finding.soleFix })
    expect(placed.summary).toContain(`zlib ${finding.soleFix ?? ''} fixes it`)
    expect(placed.summary).toContain("rebuild once the image's base or package source has")
  }

  // The npm the node image installs, which create-vite-app's artifact ships, is base image tooling
  // too: its SBOM names where each package lies.
  const nodeNpm = feed.findings.filter(
    (finding) =>
      finding.repository === viteApp &&
      finding.ecosystem === 'npm' &&
      finding.locations.every((place) => place.kind === 'image'),
  )
  expect(nodeNpm.length).toBeGreaterThan(0)
  for (const finding of nodeNpm) {
    const placed = stepIn(finding, null)
    expect(placed).toMatchObject({ command: null, state: 'image' })
    expect(placed.summary).toContain(`${finding.name} ${placed.target ?? ''} fixes it`)
    expect(placed.summary).toContain("bomscan can't say which base image update ships it")
  }
})

it('points an image finding the branch dropped since the build to the next build', async () => {
  // No recorded image ships a package the branch dropped since, so this places elysia 1.4.9,
  // which the scanned build's bun.lock installs and the branch's no longer does, in an image.
  const lockfiles = await branchLockfiles(database, elysia)
  const built: unknown = await database.get(
    'SELECT blob_sha FROM built_lockfiles WHERE repository = ? AND path = ?',
    elysia,
    'bun.lock',
  )
  const packages = await contentPackages(
    database,
    string(fields(built).get('blob_sha')),
    'bun.lock',
  )
  const identity = packages.find((found) => found.name === 'elysia' && found.version === '1.4.9')
  expect(identity).toBeDefined()
  const finding = {
    advisory: 'GHSA-test',
    ecosystem: identity?.ecosystem ?? '',
    fixed: [],
    ids: [],
    locations: [{ kind: 'image' as const, path: 'node', scope: null }],
    name: 'elysia',
    ranges: null,
    soleFix: null,
    version: '1.4.9',
  }
  const branch = branchFix(lockfiles, finding)
  expect(branch.state).toBe('fixed')
  const context = await remediationContext(database, elysia, lockfiles, null)
  const remediation = remediationOf({ ...finding, branch }, context)
  expect(remediation.state).toBe('fixed-on-branch')
  expect(remediation.steps[0]?.summary).toMatch(DROPPED)
})

it('keeps the last plan of the same lockfile when Bun fails, and reports why', async () => {
  const [report] = await auditRepository(database, new Error('Bun is unavailable.'), satus)
  expect(report?.error).toBe('Bun is unavailable.')
  const audit = (await storedAudits(database, satus)).get('bun.lock')
  expect(audit?.error).toBe('Bun is unavailable.')
  expect(audit?.plan).not.toBeNull()
  await saveRecorded(recorded.filter((entry) => entry.repository === satus))
})

it('fails a plan with the reason when a workspace manifest is missing', async () => {
  const bun = await provideBun(undefined, null)
  const opentui = 'anomalyco/opentui'
  const snapshot = (await repositorySnapshots(database, opentui)).get('bun.lock')
  const lock = (await blobText(database, snapshot?.blobSha ?? '')) ?? ''
  const context = await lockfileContext(database, opentui, 'bun.lock')
  // Bun checks the workspaces before it asks npm anything.
  await expect(
    auditLockfile(
      bun,
      'bun.lock',
      lock,
      context.filter((file) => file.path !== 'packages/core/package.json'),
    ),
  ).rejects.toThrow(MISSING_WORKSPACE)
}, 120_000)

it("takes the fix of the affected range where OSV's ranges end at one version, not an open one", () => {
  // Every recorded Alpine advisory with a fix gives the package one range, from 0 to that fix.
  const alpine = feed.findings.filter(
    (finding) => finding.ecosystem.startsWith('Alpine') && finding.fixed.length > 0,
  )
  expect(alpine.length).toBeGreaterThan(0)
  for (const finding of alpine) {
    expect(finding.soleFix).toBe(finding.fixed[0])
    expect(fixedIn(finding)).toStrictEqual({ state: 'available', version: finding.soleFix })
    expect(fixState(finding)).toBe('available')
  }
  // OSV keeps nuxt's 3.x range open beside the fixed 4.x one, so the range alone names no fix.
  const nuxtFindings = feed.findings.filter(
    (finding) => finding.repository === nuxt && finding.name === 'nuxt',
  )
  expect(nuxtFindings.length).toBeGreaterThan(0)
  for (const finding of nuxtFindings) {
    expect(finding.soleFix).toBeNull()
    expect(fixedIn(finding).state).not.toBe('available')
  }
})

it("keeps a fix unknown when bomscan can't order the versions, and orders SemVer prereleases first", async () => {
  // A real npm finding of a pnpm lockfile, at a prerelease of the version OSV lists as fixed.
  const real = feed.findings.find(
    (finding) =>
      finding.ecosystem === 'npm' &&
      finding.fixed.length === 1 &&
      finding.locations.some(
        (place) => place.kind === 'lockfile' && posix.basename(place.path) === 'pnpm-lock.yaml',
      ),
  )
  if (real === undefined) {
    throw new Error('The recordings have no npm finding of a pnpm lockfile.')
  }
  const [fix = ''] = real.fixed
  const context = await remediationContext(
    database,
    real.repository,
    await branchLockfiles(database, real.repository),
    null,
  )
  const variant = (ecosystem: string, version: string, fixed: string[]): FeedFinding => ({
    ...real,
    ecosystem,
    fixed,
    soleFix: null,
    version,
  })
  const remedy = (finding: FeedFinding): RemediationStep | undefined =>
    remediationOf({ ...finding, branch: null }, context).steps[0]

  // SemVer orders 4.0.0-rc.1 before 4.0.0, so the release fixes the prerelease.
  for (const [ecosystem, version, fixed] of [
    ['npm', `${fix}-rc.1`, fix],
    ['npm', `${fix}-0`, fix],
    ['Go', `v${fix}-beta.2`, `v${fix}`],
  ] as const) {
    const finding = variant(ecosystem, version, [fixed])
    expect(fixedIn(finding)).toStrictEqual({ state: 'available', version: fixed })
    expect(fixState(finding)).toBe('available')
  }
  expect(remedy(variant('npm', `${fix}-rc.1`, [fix]))).toMatchObject({
    state: 'fix-published',
    target: fix,
  })
  // A release after every listed fix is established as unfixed.
  expect(remedy(variant('npm', `${fix}-rc.1`, ['0.0.1']))).toMatchObject({ state: 'no-fix' })

  // PyPI's rc, Debian's ~ and epochs aren't SemVer: unknown with the reason, never no fix.
  for (const [ecosystem, version, fixed] of [
    ['PyPI', '4.0.0rc1', '4.0.0'],
    ['Debian:13', '2.41~rc1-1', '2.41-1'],
    ['Debian:13', '1:2.36-9', '2.37-1'],
    ['npm', 'not-a-version', fix],
  ] as const) {
    const finding = variant(ecosystem, version, [fixed])
    expect(fixedIn(finding).state).toBe('unknown')
    expect(fixState(finding)).toBe('unknown')
    const step = remedy(finding)
    expect(step).toMatchObject({ command: null, state: 'unknown', target: null })
    expect(step?.summary).toContain(fixed)
  }
})

it("names no fix that OSV's ranges still hold, as the upgrade advice does", () => {
  // OSV keeps nuxt's range from 3.20.0 open, so for a 3.x install there it still holds 4.6.4, the
  // listed fix.
  const advisory = feed.findings.find(
    (finding) => finding.repository === nuxt && finding.advisory === 'GHSA-f3x9-2chm-73c8',
  )
  if (advisory === undefined) {
    throw new Error('The recorded feed has no GHSA-f3x9-2chm-73c8 finding for nuxt.')
  }
  const older: FeedFinding = { ...advisory, version: '3.20.1' }
  expect(older.ranges).not.toBeNull()
  expect(fixedIn(older)).toStrictEqual({ state: 'available', version: '4.6.4' })
  expect(firstFix(older).state).toBe('none')
})
