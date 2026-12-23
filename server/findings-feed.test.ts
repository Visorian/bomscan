import { execFileSync } from 'node:child_process'
import { readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterAll, beforeAll, expect, it } from 'vitest'

import { fixedIn } from '../packages/matching/src/fixed-versions.ts'
import { findingsOf } from '../packages/matching/src/osv-findings.ts'
import type { FeedFinding, FeedRepository, FindingsFeed } from '../shared/findings-model.ts'
import { parseFindingsFeed } from '../shared/findings-model.ts'
import { array, fields, parse, string } from '../shared/json.ts'
import { groupFindings } from '../src/utils/finding-groups.ts'
import { investigationPrompt } from '../src/utils/finding-prompt.ts'
import {
  ecosystemOf,
  findingCounts,
  findingFacets,
  noPicks,
  pendingRepositories,
  scopesOf,
  searchFindings,
} from '../src/utils/findings-filters.ts'
import { exposure, orderFindings, severityRank, tierRank } from '../src/utils/findings-order.ts'
import { branchFix, branchLockfiles } from './branch-fixes.ts'
import { openDatabase } from './database.ts'
import { findingsFeed } from './findings-feed.ts'
import { matchRepository, storedRepositories } from './findings.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import { parseArtifact } from './image-artifacts.ts'
import { refreshImageInventories, saveInventory } from './image-inventory.ts'
import { recordBuiltCommit, refreshLockfiles, storedLockfiles } from './lockfile-collector.ts'
import { blobText, builtLockfile } from './lockfile-store.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { matchFiles, provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'

/*
 * The Findings tab uses recorded public lockfiles and image SBOMs matched offline against
 * advisories from api.osv.dev. elysia also gets the bomscan-sboms.json for node:24-alpine and
 * BellSoft hardened-base as its image artifact, and its merge parent be31c27 as its scanned build,
 * so one repository has images, runtime and dev lockfile findings and a build behind its branch.
 */
const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const elysia = 'elysiajs/elysia'
const elysiaBuild = '2402d0c4334fe6436d14d6e06949e71c10aafc25'
const lockfileRepositories = [
  'antfu-collective/ni',
  elysia,
  'junegunn/fzf',
  'anomalyco/opentui',
  'vitejs/create-vite-app',
]
const refreshed = ['darkroomengineering/satus', 'linxule/mcp-music-studio']

let directory = ''
let database: Database
let scanner: OsvScanner
let feed: FindingsFeed

function fixture(path: string): string {
  return fileURLToPath(new URL(`fixtures/${path}`, import.meta.url))
}

async function replayed(...names: string[]): Promise<GitHub> {
  const recorded = await Promise.all(
    names.map(async (name) =>
      parseRecordings(parse(await readFile(fixture(`github/${name}`), 'utf8'))),
    ),
  )
  return new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(recorded.flat(), token),
  )
}

async function inOrder<T>(items: readonly T[], run: (item: T) => Promise<unknown>): Promise<void> {
  await items.reduce<Promise<unknown>>(async (done, item) => {
    await done
    return await run(item)
  }, Promise.resolve())
}

beforeAll(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-feed-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
  const provided = await provideOsvScanner(join(root, '.data', 'tools'))
  const recorded = fields(parse(await readFile(fixture('osv/advisories.json'), 'utf8')))
  await writeAdvisoryDatabase(
    join(directory, 'osv'),
    array(recorded.get('records')),
    array(recorded.get('ecosystems')).map((name) => string(name)),
  )
  scanner = { ...provided, advisoryDatabase: join(directory, 'osv') }

  const collector = {
    database,
    github: await replayed('lockfiles.json', 'older-build.json'),
    scanner,
  }
  await refreshLockfiles(collector, lockfileRepositories)
  await recordBuiltCommit(collector, elysia, elysiaBuild)
  await refreshLockfiles({ database, github: await replayed('refresh.json'), scanner }, refreshed)
  await refreshImageInventories(database, await replayed('image-sboms.json'), [
    { branch: 'feat/plan-1-bomscan', repository: 'Visorian/bomscan' },
  ])
  const sboms = parse(await readFile(fixture('artifacts/bomscan-sboms.json'), 'utf8'))
  await saveInventory(
    database,
    { branch: 'main', repository: elysia },
    parseArtifact(elysia, 1, sboms),
  )
  await inOrder(
    await storedRepositories(database),
    async (repository) => await matchRepository(database, scanner, repository),
  )
  const selection = { owners: ['visorian'], repositories: [...lockfileRepositories, ...refreshed] }
  // What the page reads: the feed through its JSON form and parser.
  feed = parseFindingsFeed(parse(JSON.stringify(await findingsFeed(database, selection))))
}, 600_000)

afterAll(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

function repositoryOf(finding: FeedFinding): FeedRepository | undefined {
  return feed.repositories.find((entry) => entry.repository === finding.repository)
}

function tierOf(finding: FeedFinding): string {
  return exposure(finding, repositoryOf(finding)).tier
}

async function textOf(blobSha: string | null | undefined): Promise<string> {
  return blobSha === null || blobSha === undefined
    ? ''
    : ((await blobText(database, blobSha)) ?? '')
}

function named(finding: Pick<FeedFinding, 'name' | 'version'>): string {
  return `${finding.name}@${finding.version}`
}

it('distinguishes the GitHub Actions artifact from the individual image sources it contains', () => {
  expect(feed.repositories.find((entry) => entry.repository === elysia)).toMatchObject({
    artifactId: 1,
    contract: 'bomscan-sboms.json',
    images: [
      { service: 'hardened-base', source: 'attestation' },
      { service: 'node', source: 'engine' },
    ],
  })
})

it('orders image findings first, then runtime, then dev only, each by severity', () => {
  const ordered = orderFindings(feed.findings, feed.repositories)
  // The order doesn't depend on the order findings arrive in.
  expect(orderFindings(feed.findings.toReversed(), feed.repositories)).toStrictEqual(ordered)
  const ranks = ordered.map((finding) => [
    tierRank[exposure(finding, repositoryOf(finding)).tier],
    severityRank[finding.severity],
  ])
  expect(ranks).toStrictEqual(
    ranks.toSorted(
      ([tier = 0, level = 0], [otherTier = 0, otherLevel = 0]) =>
        tier - otherTier || level - otherLevel,
    ),
  )
  const counted = (finding: FeedFinding): string =>
    `${finding.repository} ${tierOf(finding)} ${exposure(finding, repositoryOf(finding)).observation}`
  const tally = new Map<string, number>()
  for (const finding of ordered) {
    tally.set(counted(finding), (tally.get(counted(finding)) ?? 0) + 1)
  }
  expect(Object.fromEntries(tally)).toStrictEqual({
    // The docker-cli and hardened-base SBOMs, and elysia's node and hardened-base images.
    'Visorian/bomscan image observed': 303,
    'elysiajs/elysia image observed': 8,
    // Runtime in a lockfile: without an image artifact, whether an image ships it is unknown.
    'anomalyco/opentui runtime unknown': 64,
    'darkroomengineering/satus runtime unknown': 1,
    'junegunn/fzf runtime unknown': 3,
    'vitejs/create-vite-app runtime unknown': 1,
    // elysia's images were read, and don't list these.
    'elysiajs/elysia runtime not-observed': 8,
    'anomalyco/opentui dev unknown': 8,
    'antfu-collective/ni dev unknown': 41,
    'elysiajs/elysia dev not-observed': 50,
  })
  const [first] = ordered
  expect(first === undefined ? null : [tierOf(first), first.severity]).toStrictEqual([
    'image',
    'critical',
  ])
  const last = ordered.at(-1)
  expect(last === undefined ? null : tierOf(last)).toBe('dev')

  // "Not in an image" keeps the inventory's limits: the operating systems and the files of
  // BellSoft's attested SBOM have nothing OSV matches, while node's `pkg:generic/node` purl is now matched.
  const notSeen = ordered.filter(
    (finding) => exposure(finding, repositoryOf(finding)).observation === 'not-observed',
  )
  expect(
    new Set(
      notSeen.filter((finding) => tierOf(finding) === 'runtime').map((finding) => named(finding)),
    ),
  ).toStrictEqual(new Set(['elysia@1.4.8', 'fflate@0.8.2', 'file-type@20.5.0']))
  const [limited] = notSeen
  expect(limited === undefined ? '' : exposure(limited, repositoryOf(limited)).note).toBe(
    "Not in the image inventory of the scanned build. That doesn't prove the images lack it: 116 components had no identity OSV can match; bundles can lose package names and versions.",
  )
})

it('tells a version the branch dropped since the build from one it still installs, and leaves OS packages unknown', async () => {
  const lockfiles = await branchLockfiles(database, elysia)
  // The build's own findings: its bun.lock, matched against the same advisories.
  const built = await builtLockfile(database, elysia, 'bun.lock')
  const content = await textOf(built?.blobSha)
  const output = await matchFiles(scanner, [{ content, path: 'bun.lock' }])
  const ofBuild = findingsOf(output, () => ({ kind: 'lockfile', path: 'bun.lock', scope: null }))
  // The branch head's bun.lock as GitHub served it: a version it lists is still installed.
  const head = (await storedLockfiles(database, elysia)).find((entry) => entry.path === 'bun.lock')
  const headText = await textOf(head?.blobSha)
  const states = ofBuild.map((finding) => ({ fix: branchFix(lockfiles, finding), finding }))
  for (const { fix, finding } of states) {
    expect(fix.state).toBe(headText.includes(`"${named(finding)}"`) ? 'installed' : 'fixed')
  }
  const dropped = states.filter(({ fix }) => fix.state === 'fixed')
  expect(new Set(dropped.map(({ finding }) => named(finding)))).toStrictEqual(
    new Set([
      'elysia@1.4.9',
      'glob@10.4.5',
      'js-yaml@4.1.0',
      'rollup@4.52.3',
      'smol-toml@1.4.2',
      'valibot@1.1.0',
      'zod@4.1.11',
    ]),
  )
  expect(states.some(({ fix }) => fix.state === 'installed')).toBe(true)
  // A dropped version names what replaced it, which can carry advisories of its own.
  const elysiaFix = dropped.find(({ finding }) => finding.name === 'elysia')?.fix
  expect(elysiaFix?.versions).toStrictEqual(['1.4.16'])
  expect(
    feed.findings.some(
      (finding) => finding.repository === elysia && named(finding) === 'elysia@1.4.16',
    ),
  ).toBe(true)
  expect(dropped.find(({ finding }) => finding.name === 'glob')?.fix.versions).toStrictEqual([])

  // Image findings: OS packages no lockfile installs, npm ones the unreadable bun.lockb might.
  const images = feed.findings.filter((finding) => finding.branch !== null)
  expect(
    new Set(
      images.map(
        (finding) =>
          `${finding.repository} ${ecosystemOf(finding)} ${finding.branch?.state} ${finding.branch?.reason}`,
      ),
    ),
  ).toStrictEqual(
    new Set([
      `${elysia} Alpine unknown No lockfile installs Alpine packages; the image brings it.`,
      `${elysia} Alpine unknown No lockfile installs Alpine:v3.24 packages; the image brings it.`,
      `${elysia} npm unknown The build's test/node/cjs/bun.lockb, test/node/esm/bun.lockb could not be read.`,
      'Visorian/bomscan Alpine unknown No lockfile installs Alpine packages; the image brings it.',
      'Visorian/bomscan Alpine unknown No lockfile installs Alpine:v3.22 packages; the image brings it.',
      'Visorian/bomscan Go unknown No scanned build was named for this repository.',
    ]),
  )
  // A finding only in a lockfile is the branch's own; there is no build to compare.
  expect(
    feed.findings.every(
      (finding) =>
        (finding.branch === null) === finding.locations.every((place) => place.kind === 'lockfile'),
    ),
  ).toBe(true)
}, 60_000)

it('offers a first scan for each new pick without counting it as a scanned repository', async () => {
  const selection = {
    owners: [],
    publicRepositories: ['drawdb-io/drawdb', elysia],
    repositories: ['unjs/ofetch'],
  }
  const mixed = parseFindingsFeed(await findingsFeed(database, selection))
  expect(mixed.selection).toStrictEqual(selection)
  expect(pendingRepositories(mixed)).toStrictEqual(['drawdb-io/drawdb', 'unjs/ofetch'])
  expect(mixed.repositories.map((entry) => entry.repository)).toStrictEqual([elysia])
})

it('filters installed peers by version without losing their other dependency types', () => {
  const peers = findingFacets(feed.findings, feed.repositories, { ...noPicks, scope: 'peer' })
  expect(peers.picks.scope).toBe('peer')
  expect(peers.findings.map(named)).toContain('file-type@20.5.0')
  expect(peers.findings.some((finding) => scopesOf(finding).includes('dev'))).toBe(true)
  expect(
    peers.findings.every((finding) => finding.locations.some((place) => place.peer === true)),
  ).toBe(true)
  expect(investigationPrompt(peers.findings, feed.repositories, peers.picks)).toContain(
    'peer dependency',
  )
})

it('filters by repository, service, severity, ecosystem, dependency type and fix, counting each facet by the other picks', () => {
  const ordered = orderFindings(feed.findings, feed.repositories)
  const node = findingFacets(ordered, feed.repositories, { ...noPicks, service: `${elysia} node` })
  expect(node.findings).toHaveLength(7)
  expect(
    node.findings.every((finding) =>
      finding.locations.some((place) => place.kind === 'image' && place.path === 'node'),
    ),
  ).toBe(true)
  expect(node.services.map((option) => [option.label, option.count])).toStrictEqual([
    ['docker-cli', 302],
    ['hardened-base (Visorian/bomscan)', 1],
    ['hardened-base (elysiajs/elysia)', 1],
    ['node', 7],
  ])
  expect(node.severities.reduce((total, option) => total + option.count, 0)).toBe(7)

  // Picking a severity narrows the rows but leaves the severity counts comparable.
  const medium = findingFacets(ordered, feed.repositories, { ...node.picks, severity: 'medium' })
  expect(medium.severities).toStrictEqual(
    node.severities.map((option) => ({ ...option, picked: option.value === 'medium' })),
  )
  expect(medium.findings.map((finding) => named(finding))).toStrictEqual(
    node.findings
      .filter((finding) => finding.severity === 'medium')
      .map((finding) => named(finding)),
  )

  const dev = findingFacets(ordered, feed.repositories, { ...noPicks, scope: 'dev' }).findings
  expect(dev).toHaveLength(99)
  expect(
    dev.every((finding) =>
      finding.locations.every((place) => place.kind === 'lockfile' && place.scope === 'dev'),
    ),
  ).toBe(true)
  expect(dev.every((finding) => scopesOf(finding).includes('dev'))).toBe(true)

  const unfixed = findingFacets(ordered, feed.repositories, { ...noPicks, fix: 'none' }).findings
  expect(unfixed).toHaveLength(14)
  expect(unfixed.every((finding) => fixedIn(finding).state === 'none')).toBe(true)
  // bomscan can't order Alpine versions, but each Alpine advisory's range ends at one fix.
  const fixes = findingFacets(ordered, feed.repositories, noPicks).fixes
  expect(fixes.map((option) => [option.label, option.count])).toStrictEqual([
    ['Fix released', 472],
    ['Fix not released yet', 1],
    ['No fix published', 14],
  ])
  const alpineFixes = ordered.filter(
    (finding) => finding.ecosystem.startsWith('Alpine') && finding.fixed.length > 0,
  )
  expect(alpineFixes).toHaveLength(20)
  expect(alpineFixes.map((finding) => fixedIn(finding))).toStrictEqual(
    alpineFixes.map((finding) => ({ state: 'available', version: finding.fixed[0] })),
  )

  // An ecosystem filter takes every release of it.
  const alpine = findingFacets(ordered, feed.repositories, { ...noPicks, ecosystem: 'Alpine' })
  expect(new Set(alpine.findings.map((finding) => finding.ecosystem))).toStrictEqual(
    new Set(['Alpine', 'Alpine:v3.22', 'Alpine:v3.24']),
  )
  expect(alpine.ecosystems.map((option) => [option.value, option.count])).toStrictEqual([
    ['Go', 286],
    ['npm', 168],
    ['Alpine', 22],
    ['crates.io', 11],
  ])

  const bomscan = findingFacets(ordered, feed.repositories, {
    ...noPicks,
    repository: 'Visorian/bomscan',
    service: 'gone service',
  })
  // A pick nothing in scope has lapses instead of hiding everything.
  expect(bomscan.picks).toStrictEqual({ ...noPicks, repository: 'Visorian/bomscan' })
  expect(bomscan.findings).toHaveLength(303)

  const counts = findingCounts(ordered, feed.repositories)
  expect([counts.total, counts.ignored]).toStrictEqual([486, 1])
  // satus' only finding is CI's `bun audit --ignore`d minimatch.
  expect(
    counts.repositories.find((entry) => entry.repository === 'darkroomengineering/satus')?.total,
  ).toBe(0)
  expect(Object.values(counts.severities).reduce((total, count) => total + count, 0)).toBe(486)
})

it('writes the investigation prompt for a filtered selection', () => {
  const node = findingFacets(feed.findings, feed.repositories, {
    ...noPicks,
    service: `${elysia} node`,
  })
  const prompt = investigationPrompt(node.findings, feed.repositories, node.picks)
  expect(prompt.slice(0, prompt.indexOf('\n'))).toBe(
    'Investigate whether and how these vulnerabilities can be fixed: the 7 advisories that ship in the node image of elysiajs/elysia.',
  )
  const lines = prompt.split('\n').filter((line) => line.startsWith('- '))
  // One line per package version, every advisory of it named.
  expect(lines.map((line) => line.slice(0, line.indexOf(' (')))).toStrictEqual([
    ...new Set(node.findings.map((finding) => `- ${elysia}: ${finding.name} ${finding.version}`)),
  ])
  expect(lines.find((line) => line.includes('brace-expansion'))).toBe(
    `- ${elysia}: brace-expansion 5.0.9 (npm; ships in node): 2 high, 1 medium. 5.0.12 fixes all. CVE-2026-102276, CVE-2026-102278, CVE-2026-102277`,
  )
})

it('groups the advisories of one package version into one entry that names the version fixing them', () => {
  const ordered = orderFindings(feed.findings, feed.repositories)
  const groups = groupFindings(ordered, feed.repositories)
  // Every finding sits in exactly one group, and a group never mixes package versions.
  expect(groups.reduce((total, group) => total + group.findings.length, 0)).toBe(ordered.length)
  expect(new Set(groups.map((group) => group.key)).size).toBe(groups.length)
  for (const group of groups) {
    expect(
      group.findings.every(
        (finding) =>
          finding.repository === group.repository &&
          finding.name === group.name &&
          finding.version === group.version,
      ),
    ).toBe(true)
  }
  const brace = groups.find(
    (group) =>
      group.repository === elysia && group.name === 'brace-expansion' && group.version === '5.0.9',
  )
  expect(brace?.fix).toStrictEqual({
    fixes: 3,
    total: 3,
    unknown: 0,
    unreleased: [],
    upgrade: '5.0.12',
  })
  expect(brace?.severity).toBe('high')
  expect(brace?.services).toContain('node')
  // Images come first, as in the flat order.
  const tiers = groups.map((group) => tierRank[group.tier])
  expect(tiers).toStrictEqual(tiers.toSorted((left, right) => left - right))
})

it('searches findings by package, advisory and CVE, every word ignoring case', () => {
  const byCve = searchFindings(feed.findings, 'cve-2026-102276')
  expect(byCve.map((finding) => `${finding.name} ${finding.version}`)).toContain(
    'brace-expansion 5.0.9',
  )
  expect(byCve.every((finding) => finding.cves.includes('CVE-2026-102276'))).toBe(true)
  const words = searchFindings(feed.findings, 'Brace 5.0.9')
  expect(words.length).toBeGreaterThan(0)
  expect(
    words.every((finding) => finding.name.includes('brace') && finding.version === '5.0.9'),
  ).toBe(true)
  expect(searchFindings(feed.findings, '  ')).toHaveLength(feed.findings.length)
  expect(searchFindings(feed.findings, 'no-such-package-anywhere')).toHaveLength(0)
})

it('lists a package a lockfile declares for dev and an image ships under both scopes', async () => {
  // ni's pnpm-lock.yaml declares brace-expansion 5.0.9 and postcss-selector-parser 7.1.4, which the
  // node image ships, so elysia's artifact stands in for ni's image artifact here.
  const ni = 'antfu-collective/ni'
  const sboms = parse(await readFile(fixture('artifacts/bomscan-sboms.json'), 'utf8'))
  await saveInventory(database, { branch: 'main', repository: ni }, parseArtifact(ni, 1, sboms))
  await matchRepository(database, scanner, ni)
  const own = parseFindingsFeed(
    parse(JSON.stringify(await findingsFeed(database, { owners: [], repositories: [ni] }))),
  )
  const ordered = orderFindings(own.findings, own.repositories)
  const both = ordered.filter(
    (finding) =>
      finding.locations.some((place) => place.kind === 'image') &&
      finding.locations.some((place) => place.kind === 'lockfile' && place.scope === 'dev'),
  )
  expect([...new Set(both.map((finding) => named(finding)))].toSorted()).toStrictEqual([
    'brace-expansion@5.0.9',
    'postcss-selector-parser@7.1.4',
  ])
  // The table puts them in the image tier, and the scope filter lists them there too.
  expect(both.every((finding) => exposure(finding, own.repositories[0]).tier === 'image')).toBe(
    true,
  )
  for (const finding of both) {
    expect(scopesOf(finding)).toContain('image')
    expect(scopesOf(finding)).toContain('dev')
  }
  const shipped = findingFacets(ordered, own.repositories, { ...noPicks, scope: 'image' })
  const declared = findingFacets(ordered, own.repositories, { ...noPicks, scope: 'dev' })
  expect(shipped.findings).toStrictEqual(expect.arrayContaining(both))
  expect(declared.findings).toStrictEqual(expect.arrayContaining(both))
  // The findings under both scopes count in each, so the counts add up to more than the findings.
  expect(ordered).toHaveLength(8 + 41 - both.length)
  expect(shipped.scopes.map((option) => [option.label, option.count])).toStrictEqual([
    ['Dependencies', 0],
    ['Dev dependencies', 41],
    ['Peer dependencies', 20],
    ['Image packages', 8],
  ])
}, 60_000)
