import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, rm } from 'node:fs/promises'
import { join, posix } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeAll, beforeEach, expect, it } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import { openDatabase } from './database.ts'
import { matchRepository } from './findings.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import { parseArtifact } from './image-artifacts.ts'
import { refreshImageInventories, saveInventory } from './image-inventory.ts'
import { repositoryMappings, saveMappings } from './inventory-mapping.ts'
import { searchInventories } from './inventory-search.ts'
import type { SearchResult } from './inventory-search.ts'
import { repositoryInventory } from './inventory.ts'
import type { InventoryPackage, ServiceComparison } from './inventory.ts'
import { lockfilePackages, refreshLockfiles } from './lockfile-collector.ts'
import { saveBuilt, saveContent, saveRepositoryState, saveSnapshot } from './lockfile-store.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { SettingsError } from './settings-error.ts'

/*
 * The fixtures in fixtures/inventory/ are what scripts/record-inventory.sh recorded: the
 * bomscan-sboms.json the image-sbom action writes for two public release images, and the
 * lockfiles of the commits they were built from. The expected sets below were worked out by hand
 * from those files, not with bomscan's code: for miniflux by reading its go.mod and SBOM, for
 * verdaccio with a separate script over the raw SBOM and osv-scanner's packages of its yarn.lock,
 * kept in fixtures/inventory/verdaccio/expected.json.
 */
const root = fileURLToPath(new URL('..', import.meta.url))
const token = 'replayed-personal-access-token'
const miniflux = {
  build: 'faecfa2fac61a91f4f69550bb1afd506c4b51749',
  head: 'fb043227ef6ad98569c848e8cdade0d237dab87e',
  repository: 'miniflux/v2',
}
const verdaccio = {
  build: '695ea34d1dbd13c5f82cfca9a438b2bafe06e62f',
  repository: 'verdaccio/verdaccio',
}
const bomscan = { branch: 'feat/plan-1-bomscan', repository: 'Visorian/bomscan' }
const recordedLockfiles = [
  'antfu-collective/ni',
  'elysiajs/elysia',
  'junegunn/fzf',
  'anomalyco/opentui',
  'vitejs/create-vite-app',
]
/** Tests that run the real scanner on several lockfiles; a busy host needs more than 5 s. */
const scannerTimeout = 60_000
const LEADING_V = /^v/u

let scanner: OsvScanner
let directory = ''
let database: Database

beforeAll(async () => {
  scanner = await provideOsvScanner(join(root, '.data', 'tools'))
}, 300_000)

beforeEach(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-inventory-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
})

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

function fixture(path: string): URL {
  return new URL(`fixtures/${path}`, import.meta.url)
}

/** The git blob SHA of a file, as GitHub's tree names it. */
function blobSha(content: string): string {
  const body = Buffer.from(content)
  return createHash('sha1').update(`blob ${body.length}\0`).update(body).digest('hex')
}

/** Stores a lockfile the way the collector does, parsed by the real scanner. */
async function storeLockfile(path: string, content: string): Promise<string> {
  const sha = blobSha(content)
  const packages = await lockfilePackages(scanner, path, content)
  await saveContent(database, sha, posix.basename(path), content, packages)
  return sha
}

async function storeHead(
  repository: string,
  commit: string,
  lockfiles: Record<string, string>,
): Promise<void> {
  await saveRepositoryState(database, {
    branch: 'main',
    commit,
    repository,
    tree: null,
    treeProblem: null,
  })
  await Object.entries(lockfiles).reduce(async (done, [path, content]) => {
    await done
    const sha = await storeLockfile(path, content)
    await saveSnapshot(database, repository, path, commit, { blobSha: sha, problem: null }, null)
  }, Promise.resolve())
}

async function storeBuild(
  repository: string,
  commit: string,
  lockfiles: Record<string, string>,
): Promise<void> {
  const stored = await Promise.all(
    Object.entries(lockfiles).map(async ([path, content]) => ({
      inventory: { blobSha: await storeLockfile(path, content), problem: null },
      path,
    })),
  )
  await saveBuilt(database, repository, commit, null, stored)
}

async function storeImages(repository: string, file: string): Promise<void> {
  const inventory = parseArtifact(repository, 1, parse(await readFile(fixture(file), 'utf8')))
  await saveInventory(database, { branch: 'main', repository }, inventory)
}

async function storeMiniflux(): Promise<void> {
  const build = await readFile(fixture('inventory/miniflux/build/go.mod.fixture'), 'utf8')
  const head = await readFile(fixture('inventory/miniflux/head/go.mod.fixture'), 'utf8')
  await storeHead(miniflux.repository, miniflux.head, { 'go.mod': head })
  await storeBuild(miniflux.repository, miniflux.build, { 'go.mod': build })
  await storeImages(miniflux.repository, 'inventory/miniflux/bomscan-sboms.json')
}

async function storeVerdaccio(): Promise<void> {
  const lockfile = await readFile(fixture('inventory/verdaccio/build/yarn.lock.fixture'), 'utf8')
  await storeHead(verdaccio.repository, verdaccio.build, { 'yarn.lock': lockfile })
  await storeBuild(verdaccio.repository, verdaccio.build, { 'yarn.lock': lockfile })
  await storeImages(verdaccio.repository, 'inventory/verdaccio/bomscan-sboms.json')
}

/** A token connection answered from a recording. */
async function replayed(name: string): Promise<GitHub> {
  const recordings = parseRecordings(parse(await readFile(fixture(`github/${name}`), 'utf8')))
  const replay = replayGitHub(recordings, token)
  return new GitHub({ auth: 'token', personalAccessToken: token }, replay)
}

/** `name@version|version` of each package, sorted, as the expectations write them. */
function named(packages: readonly InventoryPackage[]): string[] {
  return packages
    .map(
      (found) =>
        `${found.name.toLowerCase()}@${found.versions.map((entry) => entry.version).join('|')}`,
    )
    .toSorted()
}

function groups(service: ServiceComparison): Record<string, string[]> {
  return Object.fromEntries(
    service.undeclared.map((group) => [group.origin, named(group.packages)]),
  )
}

function versions(list: readonly { readonly version: string }[]): string[] {
  return list.map((entry) => entry.version)
}

it(
  'compares a Go image with the go.mod at its build and the branch head',
  async () => {
    await storeMiniflux()
    const inventory = await repositoryInventory(database, miniflux.repository)
    expect(inventory.images.state).toBe('current')
    const [service] = inventory.services
    if (service === undefined) {
      throw new Error('miniflux has no service.')
    }
    // "v2", the root lockfile's name, doesn't match "miniflux": every lockfile is compared.
    expect(service.mapping).toStrictEqual({
      effective: null,
      label: 'every lockfile of the repository',
      source: 'proposed',
    })
    expect(service.lockfiles).toStrictEqual([
      { at: 'build', commit: miniflux.build, path: 'go.mod', reason: null },
    ])
    // 54 packages: 18 apk, 34 modules from go.mod, the stdlib and miniflux's own module.
    expect(service.counts).toStrictEqual({ components: 54, own: 1, withoutIdentity: 0 })
    expect(groups(service)).toStrictEqual({
      'base-image': [],
      bundled: [],
      'go-binary': ['stdlib@1.27.3'],
      os: [
        'alpine-baselayout-data@3.7.2-r1',
        'alpine-baselayout@3.7.2-r1',
        'alpine-keys@2.6-r0',
        'alpine-release@3.24.3-r0',
        'apk-tools@3.0.8-r0',
        'busybox-binsh@1.37.0-r31',
        'busybox@1.37.0-r31',
        'ca-certificates-bundle@20261020-r0',
        'ca-certificates@20261020-r0',
        'libapk@3.0.8-r0',
        'libcrypto3@3.5.9-r0',
        'libssl3@3.5.9-r0',
        'musl-utils@1.2.6-r3',
        'musl@1.2.6-r3',
        'scanelf@1.3.9-r1',
        'ssl_client@1.37.0-r31',
        'tzdata@2026e-r0',
        'zlib@1.3.2-r1',
      ],
      unknown: [],
    })
    // Every module go.mod requires is linked into the binary, at the version go.mod names.
    expect(service.declaredOnly).toStrictEqual([])
    expect(service.drift.image).toStrictEqual({ entries: [], status: 'available' })
    expect(service.drift.branch.status).toBe('available')
    expect(
      service.drift.branch.entries.map((entry) => [
        entry.name,
        versions(entry.from),
        versions(entry.to),
      ]),
    ).toStrictEqual([
      ['github.com/andybalholm/brotli', ['1.2.7'], ['1.2.8']],
      ['github.com/tdewolff/minify/v2', ['2.24.24'], ['2.24.25']],
    ])
  },
  scannerTimeout,
)

it(
  'compares an npm image with the yarn.lock of its build, grouped by origin',
  async () => {
    await storeVerdaccio()
    const expected = fields(
      parse(await readFile(fixture('inventory/verdaccio/expected.json'), 'utf8')),
    )
    const inventory = await repositoryInventory(database, verdaccio.repository)
    const [service] = inventory.services
    if (service === undefined) {
      throw new Error('verdaccio has no service.')
    }
    // The root yarn.lock is named after the repository, which matches the service.
    expect(service.mapping).toStrictEqual({
      effective: { lockfile: 'yarn.lock', workspace: null },
      label: 'yarn.lock',
      source: 'proposed',
    })
    const undeclared = fields(expected.get('undeclared'))
    expect(groups(service)).toStrictEqual(
      Object.fromEntries(
        [...undeclared].map(([origin, list]) => [
          origin,
          array(list)
            .map((entry) => string(entry))
            .toSorted(),
        ]),
      ),
    )
    expect(service.declaredOnly.map((found) => found.name.toLowerCase()).toSorted()).toStrictEqual(
      array(expected.get('declaredOnly')).map((entry) => string(entry)),
    )
    expect(service.drift.image.status).toBe('available')
    expect(
      service.drift.image.entries.map((entry) => ({
        image: versions(entry.to),
        lockfile: versions(entry.from),
        name: entry.name,
      })),
    ).toStrictEqual(expected.get('imageDrift'))
    // The branch head is the built commit.
    expect(service.drift.branch).toStrictEqual({ entries: [], status: 'available' })
  },
  scannerTimeout,
)

it(
  'compares with the branch head and reports drift as unknown without the built lockfile',
  async () => {
    const head = await readFile(fixture('inventory/miniflux/head/go.mod.fixture'), 'utf8')
    await storeHead(miniflux.repository, miniflux.head, { 'go.mod': head })
    await saveBuilt(
      database,
      miniflux.repository,
      miniflux.build,
      `GitHub has no commit ${miniflux.build} in ${miniflux.repository}.`,
      [],
    )
    await storeImages(miniflux.repository, 'inventory/miniflux/bomscan-sboms.json')
    const [service] = (await repositoryInventory(database, miniflux.repository)).services
    expect(service?.lockfiles).toStrictEqual([
      {
        at: 'head',
        commit: miniflux.head,
        path: 'go.mod',
        reason: `GitHub has no commit ${miniflux.build} in ${miniflux.repository}.`,
      },
    ])
    expect(service?.drift.image.status).toBe('unknown')
    expect(service?.drift.branch.status).toBe('unknown')
    // The reason names the build whose lockfile is unknown.
    expect(service?.drift.image.status === 'unknown' ? service.drift.image.reason : null).toContain(
      miniflux.build,
    )

    // A repository whose images were never read has no services, which is not an empty image.
    await storeHead('verdaccio/verdaccio', verdaccio.build, {
      'yarn.lock': await readFile(fixture('inventory/verdaccio/build/yarn.lock.fixture'), 'utf8'),
    })
    const unread = await repositoryInventory(database, 'verdaccio/verdaccio')
    expect(unread.images.state).toBe('missing')
    expect(unread.services).toStrictEqual([])
  },
  scannerTimeout,
)

it(
  'proposes bun.lock workspaces by name and keeps the mapping chosen in Settings',
  async () => {
    await storeVerdaccio()
    await refreshLockfiles(
      { database, github: await replayed('lockfiles.json'), scanner },
      recordedLockfiles,
    )
    // opentui's bun.lock names its workspaces packages/core and packages/react.
    const opentui = await repositoryMappings(database, 'anomalyco/opentui', [
      'core',
      'react',
      'docs',
    ])
    expect(opentui.services.map((service) => [service.service, service.effective])).toStrictEqual([
      ['core', { lockfile: 'bun.lock', workspace: 'packages/core' }],
      ['react', { lockfile: 'bun.lock', workspace: 'packages/react' }],
      ['docs', null],
    ])

    await saveMappings(database, {
      changes: [{ mapping: 'none', repository: verdaccio.repository, service: 'verdaccio' }],
    })
    const chosen = await repositoryMappings(database, verdaccio.repository, ['verdaccio'])
    expect(chosen.services[0]).toMatchObject({ effective: null, source: 'none' })
    const [service] = (await repositoryInventory(database, verdaccio.repository)).services
    expect(service?.mapping.label).toBe('every lockfile of the repository')

    await expect(
      saveMappings(database, {
        changes: [
          {
            mapping: { lockfile: 'package-lock.json', workspace: null },
            repository: verdaccio.repository,
            service: 'verdaccio',
          },
        ],
      }),
    ).rejects.toThrow(SettingsError)
    await saveMappings(database, {
      changes: [{ mapping: 'proposed', repository: verdaccio.repository, service: 'verdaccio' }],
    })
    const restored = await repositoryMappings(database, verdaccio.repository, ['verdaccio'])
    expect(restored.services[0]?.source).toBe('proposed')
  },
  scannerTimeout,
)

/** Every stored place that has a package, read with plain SQL: `repository kind path version`. */
async function directQuery(name: string): Promise<string[]> {
  const lockfiles: unknown = await database.all(
    `SELECT s.repository, s.path, p.file_name, p.version FROM lockfile_snapshots s
     JOIN lockfile_packages p ON p.blob_sha = s.blob_sha WHERE p.name = ?`,
    name,
  )
  const images: unknown = await database.all(
    `SELECT repository, service, purl FROM image_components WHERE purl LIKE ?`,
    `pkg:golang/${name}@%`,
  )
  return [
    ...array(lockfiles)
      .map((row) => fields(row))
      .filter((row) => posix.basename(string(row.get('path'))) === row.get('file_name'))
      .map(
        (row) =>
          `${string(row.get('repository'))} lockfile ${string(row.get('path'))} ${string(row.get('version'))}`,
      ),
    ...array(images).map((value) => {
      const row = fields(value)
      const purl = string(row.get('purl'))
      const version = purl.slice(
        purl.indexOf('@') + 2,
        purl.includes('?') ? purl.indexOf('?') : purl.length,
      )
      return `${string(row.get('repository'))} image ${string(row.get('service'))} ${version}`
    }),
  ]
}

function places(result: SearchResult): string[] {
  return result.hits
    .flatMap((hit) =>
      hit.versions.map(
        (entry) =>
          `${hit.repository} ${hit.kind} ${hit.path} ${entry.version.replace(LEADING_V, '')}`,
      ),
    )
    .toSorted()
}

it(
  'finds a package in every repository, lockfile and image, as a direct query does',
  async () => {
    await storeMiniflux()
    await storeVerdaccio()
    await refreshLockfiles(
      { database, github: await replayed('lockfiles.json'), scanner },
      recordedLockfiles,
    )
    await refreshImageInventories(database, await replayed('image-sboms.json'), [bomscan])
    const repositories = [
      miniflux.repository,
      verdaccio.repository,
      bomscan.repository,
      ...recordedLockfiles,
    ]
    const direct = await directQuery('golang.org/x/sys')
    // miniflux's image and go.mod, fzf's go.mod and docker-cli's binaries have it.
    expect(new Set(direct.map((place) => place.slice(0, place.indexOf(' '))))).toStrictEqual(
      new Set([miniflux.repository, 'junegunn/fzf', bomscan.repository]),
    )

    const all = await searchInventories(database, repositories, 'golang.org/x/sys')
    expect(places(all)).toStrictEqual([...new Set(direct)].toSorted())

    const exact = await searchInventories(database, repositories, 'golang.org/x/sys@0.49.0')
    expect(places(exact)).toStrictEqual(
      [...new Set(direct.filter((place) => place.endsWith(' 0.49.0')))].toSorted(),
    )
    expect(exact.query.kind).toBe('exact')
    // Go's own spelling finds the same.
    const prefixed = await searchInventories(database, repositories, 'golang.org/x/sys@v0.49.0')
    expect(places(prefixed)).toStrictEqual(places(exact))

    // The versions stored are 0.33.0 and 0.37.0 in docker-cli, 0.35.0 in fzf and 0.49.0 in
    // miniflux; the range holds for these, read by hand.
    const inRange = new Set(['0.33.0', '0.35.0', '0.37.0'])
    const range = await searchInventories(
      database,
      repositories,
      'golang.org/x/sys >=0.30.0 <0.40.0',
    )
    expect(range.query.kind).toBe('range')
    const joined = await searchInventories(
      database,
      repositories,
      'golang.org/x/sys@>=0.30.0 <0.40.0',
    )
    expect(places(joined)).toStrictEqual(places(range))
    expect(places(range)).toStrictEqual(
      [
        ...new Set(direct.filter((place) => inRange.has(place.slice(place.lastIndexOf(' ') + 1)))),
      ].toSorted(),
    )
    const caret = await searchInventories(database, repositories, 'golang.org/x/sys@^0.37.0')
    expect(places(caret)).toStrictEqual(
      [...new Set(direct.filter((place) => place.endsWith(' 0.37.0')))].toSorted(),
    )

    // An npm package in verdaccio's lockfile and image, and in recorded lockfiles.
    const semver = await searchInventories(database, repositories, 'semver@~7.8.0')
    expect(
      semver.hits.every((hit) => hit.versions.every((entry) => entry.version.startsWith('7.8.'))),
    ).toBe(true)
    expect(semver.hits.some((hit) => hit.kind === 'image')).toBe(true)
  },
  scannerTimeout,
)

it(
  'refuses ranges it cannot apply, with a named error',
  async () => {
    await storeMiniflux()
    const repositories = [miniflux.repository]
    // zlib is only an Alpine package here, and Alpine versions are not SemVer.
    await expect(searchInventories(database, repositories, 'zlib@>=1.3')).rejects.toMatchObject({
      code: 'UnsupportedRange',
    })
    const exact = await searchInventories(database, repositories, 'zlib@1.3.2-r1')
    expect(places(exact)).toStrictEqual([`${miniflux.repository} image miniflux 1.3.2-r1`])
    await expect(
      searchInventories(database, repositories, 'golang.org/x/sys@~>0.49'),
    ).rejects.toMatchObject({ code: 'RangeSyntaxError' })
    await expect(
      searchInventories(database, repositories, 'golang.org/x/sys@[0.1,0.5)'),
    ).rejects.toMatchObject({ code: 'RangeSyntaxError' })
    await expect(searchInventories(database, repositories, '  ')).rejects.toMatchObject({
      code: 'EmptyQuery',
    })
  },
  scannerTimeout,
)

it(
  'gives each found version the advisories the match found for it',
  async () => {
    await refreshImageInventories(database, await replayed('image-sboms.json'), [bomscan])
    const recorded = fields(parse(await readFile(fixture('osv/advisories.json'), 'utf8')))
    const location = join(directory, 'osv')
    await writeAdvisoryDatabase(
      location,
      array(recorded.get('records')),
      // The recording has no BellSoft advisories, but the scanner needs a database to match them.
      [
        ...array(recorded.get('ecosystems')).map((name) => string(name)),
        'BellSoft Hardened Containers',
      ],
    )
    await matchRepository(database, { ...scanner, advisoryDatabase: location }, bomscan.repository)
    const row: unknown = await database.get(
      `SELECT name, version FROM findings WHERE repository = ? AND ecosystem = 'Go'
       ORDER BY name, version LIMIT 1`,
      bomscan.repository,
    )
    const finding = fields(row)
    const name = string(finding.get('name'))
    const version = string(finding.get('version'))
    const advisories: unknown = await database.all(
      `SELECT DISTINCT advisory FROM findings WHERE repository = ? AND name = ? AND version = ?
       AND origin = 'match' ORDER BY advisory`,
      bomscan.repository,
      name,
      version,
    )
    const result = await searchInventories(database, [bomscan.repository], `${name}@${version}`)
    expect(result.hits.length).toBeGreaterThan(0)
    for (const hit of result.hits) {
      expect(hit.versions.map((entry) => entry.advisories)).toStrictEqual([
        array(advisories).map((value) => string(fields(value).get('advisory'))),
      ])
    }
  },
  scannerTimeout,
)
