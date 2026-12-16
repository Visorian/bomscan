import { execFileSync } from 'node:child_process'
import { readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeEach, expect, it } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import { openDatabase } from './database.ts'
import { findingsFeed } from './findings-feed.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import type { Recording } from './github-replay.ts'
import { GitHub } from './github.ts'
import { inventoryOverview } from './inventory-api.ts'
import { refreshLockfiles } from './lockfile-collector.ts'
import type { LockfileCoverage } from './lockfile-coverage.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { OSV_SCANNER, provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { refresh } from './refresh.ts'
import type { RefreshReport } from './refresh.ts'
import { knownRepositories } from './repository-store.ts'

/*
 * token.json is the token connection's catalog from scripts/record-github.ts; selection.json is
 * Visorian's public repositories read by scripts/record-refresh.ts under the lowercase names the
 * catalog gives them. The empty repository stays separate from live recordings.
 * remediation-advisories.json holds OSV's advisories for diagram-canvas.
 */
const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const visorian = [
  'visorian/azureargus',
  'visorian/diagram-canvas',
  'visorian/envsync',
  'visorian/new-repo',
  'visorian/psmde',
  'visorian/public-workflows',
]
// Collecting six repositories runs the real osv-scanner on each lockfile.
const refreshTimeout = 120_000
let directory = ''
let database: Database

beforeEach(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-selection-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
})

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

function fixture(path: string): string {
  return fileURLToPath(new URL(`fixtures/${path}`, import.meta.url))
}

async function recordings(name: string): Promise<Recording[]> {
  const rows = parseRecordings(parse(await readFile(fixture(`github/${name}`), 'utf8')))
  if (name === 'selection.json') {
    const empty = await readFile(fixture('github/empty-repository.json'), 'utf8')
    return [...rows, ...parseRecordings(parse(empty))]
  }
  if (name === 'token.json') {
    array(rows[0]?.response.body).push({
      full_name: 'Visorian/new-repo',
      owner: { login: 'Visorian' },
      private: false,
    })
  }
  return rows
}

/** The catalog recordings without one repository, as after its owner lost it. */
function without(catalog: readonly Recording[], fullName: string): Recording[] {
  return catalog.map((recording) =>
    new URL(recording.request.url).pathname === '/user/repos'
      ? {
          request: recording.request,
          response: {
            ...recording.response,
            body: array(recording.response.body).filter(
              (entry) => fields(entry).get('full_name') !== fullName,
            ),
          },
        }
      : recording,
  )
}

async function offlineScanner(): Promise<OsvScanner> {
  const provided = await provideOsvScanner(join(root, '.data', 'tools'))
  const data = fields(parse(await readFile(fixture('osv/remediation-advisories.json'), 'utf8')))
  await writeAdvisoryDatabase(
    join(directory, 'osv'),
    array(data.get('records')),
    array(data.get('ecosystems')).map((ecosystem) => string(ecosystem)),
  )
  return { ...provided, advisoryDatabase: join(directory, 'osv') }
}

/** One refresh of a token connection whose GitHub answers from `answers`. */
async function refreshWith(
  scanner: OsvScanner | Error,
  selection: RepositorySelection,
  answers: readonly Recording[],
): Promise<RefreshReport> {
  return await refresh(
    {
      database,
      request: replayGitHub(answers, token),
      scanner: async () =>
        scanner instanceof Error ? await Promise.reject(scanner) : await Promise.resolve(scanner),
      settings: {
        configured: () => true,
        publicToken: () => token,
        connection: () => ({
          appId: '',
          auth: 'token',
          callbackUrl: '',
          clientId: '',
          clientSecret: null,
          personalAccessToken: token,
          privateKey: null,
        }),
        selection: () => selection,
      },
    },
    'api',
  )
}

/** The repositories the Findings and Inventory tabs answer for a selection. */
async function shown(selection: RepositorySelection): Promise<[string[], string[]]> {
  const feed = await findingsFeed(database, selection)
  const inventory = await inventoryOverview({ database, settings: { selection: () => selection } })
  return [
    feed.repositories.map((entry) => entry.repository),
    inventory.repositories.map((entry) => entry.repository),
  ]
}

it(
  'removes repositories an owner lost or the selection dropped, and only after reading the catalog',
  async () => {
    const scanner = await offlineScanner()
    const catalog = await recordings('token.json')
    const collected = await recordings('selection.json')
    const owner: RepositorySelection = { owners: ['visorian'], repositories: [] }

    const first = await refreshWith(scanner, owner, [...catalog, ...collected])
    expect(first.problem).toBeNull()
    // new-repo has no commit yet, so nothing of it is stored or matched.
    const stored = visorian.filter((name) => name !== 'visorian/new-repo')
    expect(first.matched.map((state) => state.repository)).toStrictEqual(stored)
    const skill = first.matched.find((state) => state.repository === 'visorian/diagram-canvas')
    expect(skill?.summary?.findings).toBeGreaterThan(0)

    // Visorian lost envsync: it leaves the database, both tabs and the next match.
    const lost = await refreshWith(scanner, owner, [
      ...without(catalog, 'Visorian/envsync'),
      ...collected,
    ])
    const remaining = stored.filter((name) => name !== 'visorian/envsync')
    expect(lost.matched.map((state) => state.repository)).toStrictEqual(remaining)
    // The tabs still list new-repo, with why its lockfiles couldn't be read.
    const listed = visorian.filter((name) => name !== 'visorian/envsync')
    await expect(knownRepositories(database)).resolves.toStrictEqual(listed)
    await expect(shown(owner)).resolves.toStrictEqual([listed, listed])

    // Deselected while the catalog can't be read: left out of matching and the tabs, but kept.
    const single: RepositorySelection = { owners: [], repositories: ['visorian/azureargus'] }
    const unread = await refreshWith(scanner, single, collected)
    expect(unread.problem).toContain('No recorded GitHub response')
    expect(unread.matched.map((state) => state.repository)).toStrictEqual(['visorian/azureargus'])
    await expect(knownRepositories(database)).resolves.toStrictEqual(listed)
    await expect(shown(single)).resolves.toStrictEqual([
      ['visorian/azureargus'],
      ['visorian/azureargus'],
    ])

    // The next refresh that reads the catalog removes the deselected repositories.
    const deselected = await refreshWith(scanner, single, [...catalog, ...collected])
    expect(deselected.matched.map((state) => state.repository)).toStrictEqual([
      'visorian/azureargus',
    ])
    await expect(knownRepositories(database)).resolves.toStrictEqual(['visorian/azureargus'])
    const findings: unknown = await database.all('SELECT DISTINCT repository FROM findings')
    expect(array(findings).map((row) => fields(row).get('repository'))).not.toContain(
      'visorian/diagram-canvas',
    )
  },
  refreshTimeout,
)

/** The lockfile coverage the Findings and Inventory tabs answer for each repository. */
async function coverage(
  selection: RepositorySelection,
): Promise<[Map<string, LockfileCoverage>, Map<string, LockfileCoverage>]> {
  const feed = await findingsFeed(database, selection)
  const inventory = await inventoryOverview({ database, settings: { selection: () => selection } })
  return [
    new Map(feed.repositories.map((entry) => [entry.repository, entry.lockfiles])),
    new Map(inventory.repositories.map((entry) => [entry.repository, entry.lockfiles])),
  ]
}

it(
  "reports lockfiles bomscan couldn't read, and failed collections, in both tabs after a restart",
  async () => {
    const scanner = await offlineScanner()
    const ni = 'antfu-collective/ni'
    const selection: RepositorySelection = { owners: ['visorian'], repositories: [ni] }
    await refreshWith(scanner, selection, [
      ...(await recordings('token.json')),
      ...(await recordings('selection.json')),
    ])
    // ni's lockfiles, as scripts/record-lockfiles.ts recorded them, include ones osv-scanner can't read.
    const github = new GitHub(
      { auth: 'token', personalAccessToken: token },
      replayGitHub(await recordings('lockfiles.json'), token),
    )
    await refreshLockfiles({ database, github, scanner }, [ni])
    github.close()

    // A restart keeps what the last collection of each repository found.
    await database.close()
    database = await openDatabase(join(directory, 'bomscan.db'))
    const [findings, inventory] = await coverage(selection)
    expect(inventory).toStrictEqual(findings)
    // new-repo has no commit, so its first collection failed and nothing is stored of it.
    const emptyRepository = findings.get('visorian/new-repo')
    expect(emptyRepository?.checkedAt).toBeTypeOf('number')
    expect(emptyRepository).toStrictEqual({
      checkedAt: emptyRepository?.checkedAt,
      collected: false,
      complete: false,
      lockfiles: [],
      problem: 'GitHub 404 reading /repos/visorian/new-repo/branches/main',
      treeProblem: null,
    })
    const unread = findings.get(ni)?.lockfiles.filter((lockfile) => lockfile.state !== 'read')
    expect(unread?.map((lockfile) => [lockfile.path, lockfile.state, lockfile.kept])).toStrictEqual(
      [
        ['test/fixtures/lockfile/bun/bun.lockb', 'unsupported', false],
        ['test/fixtures/lockfile/deno/deno.lock', 'unsupported', false],
        ['test/fixtures/lockfile/npm/package-lock.json', 'unreadable', false],
      ],
    )
    expect(
      unread?.every((lockfile) =>
        (lockfile.problem ?? '').startsWith(`osv-scanner ${OSV_SCANNER.version}`),
      ),
    ).toBe(true)
    expect(findings.get(ni)).toMatchObject({ collected: true, complete: false, problem: null })
    expect(findings.get('visorian/azureargus')).toMatchObject({ complete: true, problem: null })

    // Without a scanner nothing is read: the lockfiles stored before stay, marked incomplete.
    await refreshWith(new Error('no scanner here'), selection, [
      ...(await recordings('token.json')),
      ...(await recordings('selection.json')),
    ])
    const [after] = await coverage(selection)
    expect(after.get('visorian/azureargus')).toMatchObject({
      collected: true,
      complete: false,
      problem: 'osv-scanner is unavailable: no scanner here',
    })
  },
  refreshTimeout,
)
