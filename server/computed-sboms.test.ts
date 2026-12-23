import { createHash } from 'node:crypto'
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest'

import { parseComputedSettings } from '../shared/computed-model.ts'
import { array, fields, parse, string } from '../shared/json.ts'
import type { CheckedOut } from './build-context.ts'
import { computedSettings, updateComputedSettings } from './computed-api.ts'
import { engineFromEnvironment } from './computed-engine.ts'
import type { ComputedEngine, ToolIdentities } from './computed-engine.ts'
import { commitFile, createFixtureRepository, removeScratch, TAG } from './computed-fixture.ts'
import {
  computedImage,
  computeImages,
  covers,
  prepareImages,
  refreshImages,
  saveComputedChoice,
} from './computed-sboms.ts'
import { openDatabase } from './database.ts'
import { dockerfileServices, saveDockerfiles } from './dockerfiles.ts'
import type { Dockerfile } from './dockerfiles.ts'
import { parseReceipt } from './engine.ts'
import { findingsFeed } from './findings-feed.ts'
import { matchRepository, repositoryFindings } from './findings.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import { COMPUTED, SBOMS } from './image-artifacts.ts'
import { imageInventory, saveInventory, storedComponents } from './image-inventory.ts'
import { inventories } from './inventory.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'

/*
 * The replayed GitHub answers are Visorian/bomscan's: `feat/plan-1-bomscan` has a bomscan-sboms.json
 * artifact, `main` has none, so on `main` a refresh may compute.
 */
const repository = 'Visorian/bomscan'
const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const selection = { owners: [], repositories: [repository.toLowerCase()] }
// The real engine builds a local repository and the scanner matches its packages.
const E2E_TIMEOUT = 300_000
const scannerTimeout = 30_000
// The engine does not support RUN --network and names the line.
const BUILD_FAILURE =
  /^Visorian\/bomscan: computing its image SBOMs failed: Dockerfile\.broken: Inventory engine exited with status \d+: .*RUN flag --network/u
const TIMED_OUT =
  /computing its image SBOMs failed: Dockerfile: Inventory engine was stopped: it exceeded its 1-minute limit\.$/u
const CANCELLED =
  /computing its image SBOMs failed: Dockerfile: Inventory engine was stopped: the refresh was cancelled\.$/u
const PID = /^\d+$/u

interface Recorded {
  readonly dockerfile: Dockerfile
  readonly checkout: CheckedOut
  readonly tools: ToolIdentities
  readonly document: string
  readonly receipt: string
}

let directory = ''
let database: Database
let scanner: OsvScanner
let recorded: Recorded
let braceExpansion: unknown[]

function fixture(path: string): string {
  return fileURLToPath(new URL(`fixtures/${path}`, import.meta.url))
}

beforeAll(async () => {
  scanner = await provideOsvScanner(join(root, '.data', 'tools'))
  const data = fields(parse(await readFile(fixture('computed/brace-expansion.json'), 'utf8')))
  const checkout = fields(data.get('checkout'))
  const dockerfile = fields(data.get('dockerfile'))
  const tools = fields(data.get('tools'))
  const tool = (name: string): { readonly sha256: string; readonly version: string } => {
    const entry = fields(tools.get(name))
    return { sha256: string(entry.get('sha256')), version: string(entry.get('version')) }
  }
  recorded = {
    checkout: {
      commit: string(checkout.get('commit')),
      tags: array(checkout.get('tags')).map((tag) => string(tag)),
    },
    dockerfile: {
      path: string(dockerfile.get('path')),
      service: string(dockerfile.get('service')),
    },
    document: string(data.get('document')),
    receipt: string(data.get('receipt')),
    tools: { engine: tool('engine'), ...(tools.has('syft') ? { syft: tool('syft') } : {}) },
  }
  const advisories = fields(parse(await readFile(fixture('osv/advisories.json'), 'utf8')))
  braceExpansion = array(advisories.get('records')).filter((record) =>
    array(fields(record).get('affected')).some(
      (affected) => fields(fields(affected).get('package')).get('name') === 'brace-expansion',
    ),
  )
}, E2E_TIMEOUT)

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'bomscan-computed-test-'))
  database = await openDatabase(join(directory, 'bomscan.db'))
})

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

async function sha256(path: string): Promise<string> {
  return createHash('sha256')
    .update(await readFile(path))
    .digest('hex')
}

/** A token connection answered from a recording. */
async function replayed(name: string): Promise<GitHub> {
  const text = await readFile(fixture(`github/${name}`), 'utf8')
  return new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(parseRecordings(parse(text)), token),
  )
}

/** Reads the repository's images on `branch` at `commit`, as a refresh does. */
async function refreshOn(
  name: string,
  branch: string,
  commit: string,
  engine: ComputedEngine | null,
): Promise<Awaited<ReturnType<typeof refreshImages>>> {
  const github = await replayed(name)
  try {
    return await refreshImages(database, github, engine, { branch, commit, repository })
  } finally {
    github.close()
  }
}

/** Stores the recorded computation, as a refresh that computed it would, with the switch on. */
async function storeRecorded(tools = recorded.tools): Promise<void> {
  const { checkout, dockerfile } = recorded
  const image = computedImage(
    { ...dockerfile, context: '.' },
    { document: recorded.document, receipt: parseReceipt(recorded.receipt) },
    checkout,
    tools,
  )
  await saveDockerfiles(database, repository, [dockerfile.path], true)
  await saveComputedChoice(database, repository, { directories: [], enabled: true, excluded: [] })
  await saveInventory(
    database,
    { branch: 'main', repository },
    {
      artifactId: null,
      build: { runId: null, runUrl: null, sha: checkout.commit },
      contract: COMPUTED,
      images: [image],
      scannedAt: Date.now(),
    },
  )
}

/** An engine whose executables don't exist. */
function absentEngine(): ComputedEngine {
  return {
    cache: join(directory, 'cache'),
    executable: join(directory, 'missing', 'bomscan-engine'),
    syft: join(directory, 'missing', 'syft'),
    syftPin: join(root, 'tools/syft.json'),
    timeout: E2E_TIMEOUT,
  }
}

/** Process IDs whose command line contains every one of `parts`, such as a RUN's arguments. */
async function processes(...parts: string[]): Promise<number[]> {
  const pids = (await readdir('/proc')).filter((entry) => PID.test(entry))
  const lines = await Promise.all(
    pids.map(async (pid) => await readFile(`/proc/${pid}/cmdline`, 'utf8').catch(() => '')),
  )
  return pids
    .filter((_, index) => {
      const args = (lines[index] ?? '').split('\0')
      return parts.every((part) => args.includes(part))
    })
    .map(Number)
}

/** Waits until a process with all of `parts` runs, such as a build's RUN. */
async function running(...parts: string[]): Promise<void> {
  // The base image download comes first.
  await vi.waitFor(
    async () => {
      await expect(processes(...parts)).resolves.not.toHaveLength(0)
    },
    { interval: 100, timeout: 60_000 },
  )
}

async function matched(): Promise<{ advisory: string; images: string[] }[]> {
  const location = join(directory, 'advisories')
  await writeAdvisoryDatabase(location, braceExpansion, ['npm'])
  const state = await matchRepository(
    database,
    { ...scanner, advisoryDatabase: location },
    repository,
  )
  expect(state.error).toBeNull()
  const { findings } = await repositoryFindings(database, repository)
  return findings.map((finding) => ({
    advisory: finding.advisory,
    images: finding.locations.filter((place) => place.kind === 'image').map((place) => place.path),
  }))
}

it('names each Dockerfile service after its directory or file, and by path when names collide', () => {
  expect(
    dockerfileServices('owner/shop', [
      'Dockerfile',
      'apps/api/Dockerfile',
      'apps/web/Containerfile',
      'worker.Dockerfile',
      'Dockerfile.worker',
    ]),
  ).toStrictEqual([
    { path: 'Dockerfile', service: 'shop' },
    { path: 'Dockerfile.worker', service: 'Dockerfile.worker' },
    { path: 'apps/api/Dockerfile', service: 'api' },
    { path: 'apps/web/Containerfile', service: 'web' },
    { path: 'worker.Dockerfile', service: 'worker.Dockerfile' },
  ])
})

it(
  'keeps a CI artifact authoritative when a computed inventory exists, and computes nothing',
  async () => {
    await storeRecorded()
    const read = await refreshOn(
      'image-sboms.json',
      'feat/plan-1-bomscan',
      recorded.checkout.commit,
      absentEngine(),
    )
    expect(read).toStrictEqual({ artifact: 'read', computed: { problem: null, status: 'ci' } })
    const state = await imageInventory(database, repository)
    expect(state).toMatchObject({ error: null, stale: false })
    expect(state.inventory?.contract).toBe(SBOMS)
    expect(state.inventory?.images.map((image) => [image.service, image.computed])).toStrictEqual([
      ['docker-cli', null],
      ['hardened-base', null],
    ])

    // A branch without an artifact doesn't make the CI inventory computed either.
    const none = await refreshOn(
      'image-sboms.json',
      'main',
      recorded.checkout.commit,
      absentEngine(),
    )
    expect(none).toStrictEqual({ artifact: 'none', computed: { problem: null, status: 'ci' } })
    expect((await imageInventory(database, repository)).inventory?.contract).toBe(SBOMS)
  },
  scannerTimeout,
)

it(
  'marks computed images in Findings and Inventory, and removes them at the refresh after the switch is turned off',
  async () => {
    await storeRecorded()
    await expect(matched()).resolves.toStrictEqual([
      { advisory: 'GHSA-3jxr-9vmj-r5cp', images: ['bomscan'] },
      { advisory: 'GHSA-6j4f-fj2g-mc7p', images: ['bomscan'] },
      { advisory: 'GHSA-f886-m6hf-6m8v', images: ['bomscan'] },
      { advisory: 'GHSA-mh99-v99m-4gvg', images: ['bomscan'] },
      { advisory: 'GHSA-q2hr-2g5m-vwhr', images: ['bomscan'] },
      { advisory: 'GHSA-qhr7-859c-m2p7', images: ['bomscan'] },
      { advisory: 'GHSA-rgw5-rvv9-x895', images: ['bomscan'] },
    ])
    const feed = await findingsFeed(database, selection)
    expect(feed.repositories).toMatchObject([
      {
        contract: COMPUTED,
        imageState: 'read',
        images: [
          {
            computed: true,
            reference: `Dockerfile@${recorded.checkout.commit.slice(0, 12)}`,
            source: `bomscan-engine ${recorded.tools.engine.version} (native)`,
          },
        ],
      },
    ])
    const [inventory] = await inventories(database, [repository])
    expect(inventory?.images).toMatchObject({ contract: COMPUTED, state: 'current' })
    expect(inventory?.services[0]?.computed).toMatchObject({
      approach: 'bomscan-engine native build',
      commit: recorded.checkout.commit,
      dockerfile: 'Dockerfile',
      platform: 'linux/amd64',
      context: '.',
      tags: [TAG],
      target: null,
    })

    await saveComputedChoice(database, repository, {
      directories: [],
      enabled: false,
      excluded: [],
    })
    const off = await refreshOn('image-sboms.json', 'main', recorded.checkout.commit, null)
    expect(off.computed).toStrictEqual({ problem: null, status: 'removed' })
    await expect(matched()).resolves.toStrictEqual([])
    const [after] = await inventories(database, [repository])
    expect(after).toMatchObject({ images: { state: 'missing' }, services: [] })
    expect((await findingsFeed(database, selection)).repositories).toMatchObject([
      { images: [], imageState: 'none' },
    ])
  },
  scannerTimeout,
)

it('reports missing prerequisites before collection and keeps the computed inventory, marked stale', async () => {
  await storeRecorded()
  const engine = absentEngine()
  const report = await refreshOn('image-sboms.json', 'main', 'a'.repeat(40), engine)
  expect(report.computed.status).toBe('failed')
  // Other host prerequisites, such as subordinate IDs, may be missing too and come first.
  expect(report.computed.problem).toContain('computed SBOMs need ')
  expect(report.computed.problem).toContain(
    `the engine at ${engine.executable} (run bun run build:engine)`,
  )
  expect(report.computed.problem).toContain(`the pinned Syft at ${engine.syft}`)
  const state = await imageInventory(database, repository)
  expect(state).toMatchObject({ error: report.computed.problem, stale: true })
  expect(state.inventory?.images[0]?.computed?.commit).toBe(recorded.checkout.commit)
})

it('refuses a refresh with what each runtime lacks when auto finds neither usable', async () => {
  await storeRecorded()
  const runner = join(directory, 'missing', 'engine-vm')
  const engine: ComputedEngine = { ...absentEngine(), runner, runtime: 'auto' }
  const report = await refreshOn('image-sboms.json', 'main', 'a'.repeat(40), engine)
  expect(report.computed.status).toBe('failed')
  // What the native check names first depends on the host (its platform, kernel, namespaces).
  expect(report.computed.problem).toContain('computed SBOMs need native: ')
  expect(report.computed.problem).toContain(
    `; unkernel: the unkernel runner at ${runner} (run bun install in engine-vm)`,
  )
})

it('reuses inventories without Syft and recomputes when the available tools change', async () => {
  const tools = { engine: recorded.tools.engine }
  const withSyft = { ...tools, syft: { version: '1.57.2', sha256: 'a'.repeat(64) } }
  const target = [{ ...recorded.dockerfile, context: '.' }]
  const { commit } = recorded.checkout
  await storeRecorded(tools)
  const before = await imageInventory(database, repository)
  expect(before.inventory?.images[0]?.computed).not.toHaveProperty('syft')
  expect(covers(before, commit, target, tools, null)).toBe(true)
  expect(covers(before, commit, target, withSyft, null)).toBe(false)
  await storeRecorded(withSyft)
  const after = await imageInventory(database, repository)
  expect(covers(after, commit, target, tools, null)).toBe(false)
  expect(covers(after, commit, target, withSyft, null)).toBe(true)
})

it('invalidates stored computed inventories when the operator Go proxy configuration changes', async () => {
  await storeRecorded()
  const target = [{ ...recorded.dockerfile, context: '.' }]
  const offState = await imageInventory(database, repository)
  expect(covers(offState, recorded.checkout.commit, target, recorded.tools, null)).toBe(true)
  expect(
    covers(offState, recorded.checkout.commit, target, recorded.tools, {
      scope: 'repo:visorian/bomscan',
      upstream: 'https://proxy.golang.org',
    }),
  ).toBe(false)

  // Persisting a build computed with a specific scope + upstream round-trips through SQLite.
  const proxyConfig = {
    scope: 'repo:visorian/bomscan',
    upstream: 'https://proxy.one.example',
  }
  const withProxy = computedImage(
    { ...recorded.dockerfile, context: '.' },
    { document: recorded.document, receipt: parseReceipt(recorded.receipt) },
    recorded.checkout,
    recorded.tools,
    proxyConfig,
  )
  await saveInventory(
    database,
    { branch: 'main', repository },
    {
      artifactId: null,
      build: { runId: null, runUrl: null, sha: recorded.checkout.commit },
      contract: COMPUTED,
      images: [withProxy],
      scannedAt: Date.now(),
    },
  )
  const onState = await imageInventory(database, repository)
  expect(covers(onState, recorded.checkout.commit, target, recorded.tools, proxyConfig)).toBe(true)
  expect(covers(onState, recorded.checkout.commit, target, recorded.tools, null)).toBe(false)
  expect(
    covers(onState, recorded.checkout.commit, target, recorded.tools, {
      scope: 'owner:visorian',
      upstream: 'https://proxy.one.example',
    }),
  ).toBe(false)
  expect(
    covers(onState, recorded.checkout.commit, target, recorded.tools, {
      scope: 'repo:visorian/bomscan',
      upstream: 'https://proxy.two.example',
    }),
  ).toBe(false)
})

/** The guest an unkernel build runs in, as engine-vm's `runtime` names it. */
const GUEST = {
  distro: { image: 'debian-13.7-d52108f96c62d403', sha256: 'd'.repeat(64) },
  kernel: { sha256: '1'.repeat(64) },
  name: 'unkernel',
  sdk: { version: '0.2.0-261128-df6d726' },
} as const

it('requires a separate browser opt-in to build over CI and keeps CI on failure', async () => {
  const branch = 'feat/plan-1-bomscan'
  const engine: ComputedEngine = { ...absentEngine(), browserGuest: GUEST, runtime: 'unkernel' }
  const refresh = async () =>
    await refreshOn('image-sboms.json', branch, recorded.checkout.commit, engine)
  await storeRecorded()
  expect((await refresh()).computed.status).toBe('ci')
  const sources = { database, engine, settings: { selection: () => selection } }
  const initial = parseComputedSettings(await computedSettings(sources))
  expect(initial).toMatchObject({
    browser: true,
    repositories: [{ authoritative: SBOMS, enabled: false, repository }],
  })
  const choice = { directories: [], enabled: true, excluded: [], repository }
  const updated = parseComputedSettings(
    await updateComputedSettings(sources, { changes: [choice] }),
  )
  expect(updated.repositories[0]?.enabled).toBe(true)
  const result = await refresh()
  expect(result.artifact).toBe('none')
  expect(result.computed.status).toBe('failed')
  await expect(imageInventory(database, repository)).resolves.toMatchObject({
    inventory: { contract: SBOMS },
    stale: true,
  })
  await updateComputedSettings(sources, { changes: [{ ...choice, enabled: false }] })
  expect((await refresh()).computed.status).toBe('ci')
  expect((await imageInventory(database, repository)).stale).toBe(false)
})

/** The recorded receipt, as the engine writes it for an arm64 build. */
function arm64Receipt(): string {
  const receipt = fields(parse(recorded.receipt))
  return JSON.stringify({
    ...Object.fromEntries(receipt),
    platform: { architecture: 'arm64', os: 'linux' },
  })
}

/** Stores the recorded computation as an unkernel build with `tools`. */
async function storeUnkernel(tools: ToolIdentities): Promise<void> {
  const image = computedImage(
    { ...recorded.dockerfile, context: '.' },
    { document: recorded.document, receipt: parseReceipt(arm64Receipt()) },
    recorded.checkout,
    tools,
    null,
    'linux/arm64',
  )
  await saveDockerfiles(database, repository, [recorded.dockerfile.path], true)
  await saveComputedChoice(database, repository, { directories: [], enabled: true, excluded: [] })
  await saveInventory(
    database,
    { branch: 'main', repository },
    {
      artifactId: null,
      build: { runId: null, runUrl: null, sha: recorded.checkout.commit },
      contract: COMPUTED,
      images: [image],
      scannedAt: Date.now(),
    },
  )
}

it('records the platform and guest of an unkernel build and computes again when either changes', async () => {
  const tools: ToolIdentities = { ...recorded.tools, runtime: GUEST }
  await storeUnkernel(tools)
  const state = await imageInventory(database, repository)
  expect(state.inventory?.images[0]?.computed).toMatchObject({
    approach: 'bomscan-engine unkernel build',
    platform: 'linux/arm64',
    runtime: GUEST,
  })
  const target = [{ ...recorded.dockerfile, context: '.' }]
  const { commit } = recorded.checkout
  expect(covers(state, commit, target, tools, null)).toBe(true)
  expect(covers(state, commit, target, recorded.tools, null)).toBe(false)
  expect(
    covers(
      state,
      commit,
      target,
      { ...tools, runtime: { ...GUEST, sdk: { version: '0.3.0' } } },
      null,
    ),
  ).toBe(false)
  expect(
    covers(
      state,
      commit,
      target,
      { ...tools, runtime: { ...GUEST, distro: { ...GUEST.distro, sha256: 'e'.repeat(64) } } },
      null,
    ),
  ).toBe(false)

  await storeRecorded()
  const native = await imageInventory(database, repository)
  expect(native.inventory?.images[0]?.computed).not.toHaveProperty('runtime')
  expect(covers(native, commit, target, recorded.tools, null)).toBe(true)
  expect(covers(native, commit, target, tools, null)).toBe(false)
})

it('takes the coverage of a computed image from its receipt, unknown for an earlier engine', () => {
  const coverage = (receipt: string) =>
    computedImage(
      { ...recorded.dockerfile, context: '.' },
      { document: recorded.document, receipt: parseReceipt(receipt) },
      recorded.checkout,
      recorded.tools,
    ).coverage
  const gaps = [{ classifier: null, code: 'unsupported-ecosystem', ecosystem: 'java-archive' }]
  const receipt = Object.fromEntries(fields(parse(recorded.receipt)))
  expect(coverage(recorded.receipt)).toBeNull()
  expect(
    coverage(JSON.stringify({ ...receipt, coverage: { complete: false, gaps } })),
  ).toStrictEqual({ complete: false, gaps })
})

it('refuses an engine receipt for another platform than the one requested', () => {
  expect(() =>
    computedImage(
      { ...recorded.dockerfile, context: '.' },
      { document: recorded.document, receipt: parseReceipt(recorded.receipt) },
      recorded.checkout,
      { ...recorded.tools, runtime: GUEST },
      null,
      'linux/arm64',
    ),
  ).toThrow('the engine built linux/amd64, not the requested linux/arm64')
})

it('refreshing an unchanged unkernel target reuses its inventory without starting a guest build', async () => {
  const runner = join(directory, 'engine-vm')
  const answer = {
    distro: GUEST.distro,
    engine: recorded.tools.engine,
    kernel: GUEST.kernel,
    platform: 'linux/arm64',
    runtime: 'unkernel',
    sdk: GUEST.sdk,
    syft: recorded.tools.syft,
  }
  await writeFile(
    runner,
    `#!/bin/sh\nif [ "$1" = runtime ]; then printf '%s\\n' '${JSON.stringify(answer)}'; exit 0; fi\n: > "$0.built"\nexit 1\n`,
  )
  await chmod(runner, 0o755)
  await storeUnkernel({ ...recorded.tools, runtime: GUEST })
  const engine: ComputedEngine = { ...absentEngine(), runner, runtime: 'unkernel' }
  const report = await refreshOn('image-sboms.json', 'main', recorded.checkout.commit, engine)
  expect(report.computed).toStrictEqual({ problem: null, status: 'unchanged' })
  await expect(readFile(`${runner}.built`)).rejects.toThrow('ENOENT')
})

it('passes the build arguments of a replayed target to the engine it runs', async () => {
  const source = join(directory, 'source')
  const commit = await createFixtureRepository(source)
  const runner = join(directory, 'engine-vm')
  // Records its arguments, one per line, then fails the build.
  await writeFile(runner, `#!/bin/sh\nprintf '%s\\n' "$@" > "$0.args"\nexit 1\n`, { mode: 0o755 })
  const engine: ComputedEngine = {
    ...absentEngine(),
    remote: () => `file://${source}`,
    runner,
    runtime: 'unkernel',
  }
  await expect(
    computeImages(
      engine,
      {
        buildArgs: { VERSION: 'v1.34.0' },
        commit,
        dockerfiles: [{ ...recorded.dockerfile, context: '.' }],
        repository,
        token: null,
      },
      { ...recorded.tools, runtime: GUEST },
    ),
  ).rejects.toThrow('Inventory engine exited with status 1')
  const args = (await readFile(`${runner}.args`, 'utf8')).trim().split('\n')
  expect(args).toContain('VERSION=v1.34.0')
  expect(args[args.indexOf('VERSION=v1.34.0') - 1]).toBe('--build-arg')
  expect(args[args.indexOf('--platform') + 1]).toBe('linux/arm64')
})

it.skipIf(process.env['BOMSCAN_E2E'] !== '1')(
  'computes, stores and matches a Dockerfile without Syft, reuses it, and keeps it stale when a build fails',
  async () => {
    const source = join(directory, 'source')
    const commit = await createFixtureRepository(source)
    // The engine cache holds files of subordinate IDs, which only removeScratch can remove.
    const cache = await mkdtemp(join(tmpdir(), 'bomscan-computed-cache-'))
    const engine: ComputedEngine = {
      ...engineFromEnvironment(root, directory),
      cache,
      remote: () => `file://${source}`,
      syft: '',
    }
    try {
      await saveDockerfiles(database, repository, ['Dockerfile'], true)
      await saveComputedChoice(database, repository, {
        directories: [],
        enabled: true,
        excluded: [],
      })

      const first = await refreshOn('image-sboms.json', 'main', commit, engine)
      expect(first.computed).toStrictEqual({ problem: null, status: 'computed' })
      const state = await imageInventory(database, repository)
      expect(state).toMatchObject({ error: null, stale: false })
      expect(state.inventory).toMatchObject({
        artifactId: null,
        build: { sha: commit },
        contract: COMPUTED,
      })
      const [image] = state.inventory?.images ?? []
      expect(image?.computed).not.toHaveProperty('syft')
      expect(image).toMatchObject({
        computed: {
          commit,
          dockerfile: 'Dockerfile',
          engine: { sha256: await sha256(engine.executable) },
          platform: 'linux/amd64',
          tags: [TAG],
        },
        digest: null,
        service: 'bomscan',
      })
      const receipt = fields(image?.computed?.receipt)
      expect(receipt.get('filesystemDigest')).toBe(image?.computed?.filesystemDigest)
      expect(
        (await storedComponents(database, repository, 'bomscan')).map(
          (component) => component.purl,
        ),
      ).toContain('pkg:npm/brace-expansion@1.1.11')
      const findings = await matched()
      expect(findings).toHaveLength(7)
      expect(findings.every((finding) => finding.images.join(',') === 'bomscan')).toBe(true)

      const again = await refreshOn('image-sboms.json', 'main', commit, engine)
      expect(again.computed).toStrictEqual({ problem: null, status: 'unchanged' })

      // Changing the operator Go proxy cache config at the same commit must rebuild, not skip.
      const withProxyEngine: ComputedEngine = {
        ...engine,
        depCache: {
          goproxyMode: 'repository',
          goproxyUpstream: 'https://proxy.one.example',
        },
      }
      const proxyEnabled = await refreshOn('image-sboms.json', 'main', commit, withProxyEngine)
      expect(proxyEnabled.computed).toStrictEqual({ problem: null, status: 'computed' })
      const proxyState = await imageInventory(database, repository)
      expect(proxyState.inventory?.images[0]?.computed?.depCacheGoproxy).toStrictEqual({
        scope: 'repo:visorian/bomscan',
        upstream: 'https://proxy.one.example',
      })
      const proxyUnchanged = await refreshOn('image-sboms.json', 'main', commit, withProxyEngine)
      expect(proxyUnchanged.computed).toStrictEqual({ problem: null, status: 'unchanged' })
      const proxyUpstreamChanged = await refreshOn('image-sboms.json', 'main', commit, {
        ...engine,
        depCache: {
          goproxyMode: 'repository',
          goproxyUpstream: 'https://proxy.two.example',
        },
      })
      expect(proxyUpstreamChanged.computed).toStrictEqual({ problem: null, status: 'computed' })

      // A Dockerfile that copies from its own directory builds with that directory as context.
      await commitFile(source, 'web/package.json', '{"name":"minimatch","version":"3.0.4"}\n')
      const web = await commitFile(
        source,
        'web/Dockerfile',
        'FROM scratch\nCOPY package.json /app/node_modules/minimatch/package.json\n',
      )
      await saveDockerfiles(database, repository, ['Dockerfile', 'web/Dockerfile'], true)
      await saveComputedChoice(database, repository, {
        directories: ['web/Dockerfile'],
        enabled: true,
        excluded: [],
      })
      const both = await refreshOn('image-sboms.json', 'main', web, engine)
      expect(both.computed).toStrictEqual({ problem: null, status: 'computed' })
      const built = (await imageInventory(database, repository)).inventory?.images ?? []
      expect(built.map((entry) => [entry.service, entry.computed?.context])).toStrictEqual([
        ['bomscan', '.'],
        ['web', 'web'],
      ])
      expect(
        (await storedComponents(database, repository, 'web')).map((component) => component.purl),
      ).toContain('pkg:npm/minimatch@3.0.4')

      // The engine does not support RUN --network, so the second Dockerfile fails the computation.
      const next = await commitFile(
        source,
        'Dockerfile.broken',
        'FROM scratch\nRUN --network=none true\n',
      )
      await saveDockerfiles(
        database,
        repository,
        ['Dockerfile', 'Dockerfile.broken', 'web/Dockerfile'],
        true,
      )
      const broken = await refreshOn('image-sboms.json', 'main', next, engine)
      expect(broken.computed.status).toBe('failed')
      expect(broken.computed.problem).toMatch(BUILD_FAILURE)
      const kept = await imageInventory(database, repository)
      expect(kept.stale).toBe(true)
      expect(kept.inventory?.images.map((entry) => entry.computed?.commit)).toStrictEqual([
        web,
        web,
      ])
    } finally {
      await removeScratch(cache)
    }
  },
  E2E_TIMEOUT,
)

it.skipIf(process.env['BOMSCAN_E2E'] !== '1')(
  'stops a hanging build at its limit and on cancellation, leaving no process or checkout behind',
  async () => {
    const source = join(directory, 'source')
    await createFixtureRepository(source)
    // A RUN that never returns within the test; its distinctive argument finds the process.
    const seconds = '7919'
    const base = process.env['BOMSCAN_E2E_BASE'] ?? 'alpine:3.22'
    const commit = await commitFile(source, 'Dockerfile', `FROM ${base}\nRUN sleep ${seconds}\n`)
    const cache = await mkdtemp(join(tmpdir(), 'bomscan-computed-cache-'))
    // Checkouts go to the temporary directory, which this test reads afterwards.
    const temporary = join(directory, 'tmp')
    await mkdir(temporary)
    vi.stubEnv('TMPDIR', temporary)
    const engine: ComputedEngine = {
      ...engineFromEnvironment(root, directory),
      cache,
      remote: () => `file://${source}`,
    }
    const leftovers = async (): Promise<{ processes: number[]; checkouts: string[] }> => ({
      // Only the checkouts; the database keeps its own temporary files there too.
      checkouts: (await readdir(temporary)).filter((name) => name.startsWith('bomscan-computed-')),
      processes: [...(await processes('sleep', seconds)), ...(await processes('--cache', cache))],
    })
    try {
      await storeRecorded()

      // Advance the server's deadline only once the real RUN is underway.
      // The batch deadline below belongs to the Go process and uses real time.
      const limited = { ...engine, timeout: 60_000 }
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true })
      try {
        const timedOut = refreshOn('image-sboms.json', 'main', commit, limited)
        await running('sleep', seconds)
        vi.advanceTimersByTime(limited.timeout)
        const late = await timedOut
        expect(late.computed.status).toBe('failed')
        expect(late.computed.problem).toMatch(TIMED_OUT)
      } finally {
        vi.useRealTimers()
      }
      await expect(leftovers()).resolves.toStrictEqual({ checkouts: [], processes: [] })
      const kept = await imageInventory(database, repository)
      expect(kept.stale).toBe(true)
      expect(kept.inventory?.images[0]?.computed?.commit).toBe(recorded.checkout.commit)

      const stop = new AbortController()
      const cancelled = refreshOn('image-sboms.json', 'main', commit, {
        ...engine,
        signal: stop.signal,
      })
      await running('sleep', seconds)
      stop.abort()
      const stopped = await cancelled
      expect(stopped.computed.problem).toMatch(CANCELLED)
      await expect(leftovers()).resolves.toStrictEqual({ checkouts: [], processes: [] })
      expect((await imageInventory(database, repository)).stale).toBe(true)

      // Multi-Dockerfile batch: per-target timeout and cancellation attribute the slow target
      // and leave no child processes or checkouts behind.
      const batchSeconds = '7928'
      await commitFile(
        source,
        'Dockerfile.fast',
        'FROM scratch\nCOPY package.json /app/node_modules/brace-expansion/package.json\n',
      )
      const batchCommit = await commitFile(
        source,
        'Dockerfile.slow',
        `FROM ${base}\nRUN sleep ${batchSeconds}\n`,
      )
      await saveDockerfiles(database, repository, ['Dockerfile.fast', 'Dockerfile.slow'], true)
      const batchLeftovers = async (): Promise<{ processes: number[]; checkouts: string[] }> => ({
        checkouts: (await readdir(temporary)).filter((name) =>
          name.startsWith('bomscan-computed-'),
        ),
        processes: [
          ...(await processes('sleep', batchSeconds)),
          ...(await processes('--cache', cache)),
        ],
      })

      const batchTimedOut = refreshOn('image-sboms.json', 'main', batchCommit, {
        ...engine,
        timeout: 10_000,
      })
      await running('sleep', batchSeconds)
      const lateBatch = await batchTimedOut
      expect(lateBatch.computed.status).toBe('failed')
      expect(lateBatch.computed.problem).toContain('Dockerfile.slow:')
      expect(lateBatch.computed.problem).toContain('exceeded its')
      await expect(batchLeftovers()).resolves.toStrictEqual({ checkouts: [], processes: [] })
      expect((await imageInventory(database, repository)).stale).toBe(true)

      const stopBatch = new AbortController()
      const batchCancelled = refreshOn('image-sboms.json', 'main', batchCommit, {
        ...engine,
        signal: stopBatch.signal,
      })
      await running('sleep', batchSeconds)
      stopBatch.abort()
      const stoppedBatch = await batchCancelled
      expect(stoppedBatch.computed.status).toBe('failed')
      expect(stoppedBatch.computed.problem).toContain('the refresh was cancelled.')
      await expect(batchLeftovers()).resolves.toStrictEqual({ checkouts: [], processes: [] })
      expect((await imageInventory(database, repository)).stale).toBe(true)
    } finally {
      vi.unstubAllEnvs()
      await removeScratch(cache)
    }
  },
  E2E_TIMEOUT,
)

it('drops CI images and clears the read error when switching to public lockfiles alone', async () => {
  const branch = 'feat/plan-1-bomscan'
  const { commit } = recorded.checkout
  const engine = absentEngine()
  const ci = await refreshOn('image-sboms.json', branch, commit, engine)
  expect(ci.artifact).toBe('read')
  const github = new GitHub({ auth: 'public' }, replayGitHub([], token))
  try {
    const target = { branch, commit, repository }
    await prepareImages(database, github, engine, target, 'Tree truncated')
    await expect(imageInventory(database, repository)).resolves.toMatchObject({
      inventory: { contract: SBOMS },
      stale: true,
    })
    const result = await refreshImages(database, github, engine, target)
    expect(result.computed.status).toBe('removed')
    await expect(imageInventory(database, repository)).resolves.toMatchObject({
      inventory: null,
      error: null,
      stale: false,
    })
  } finally {
    github.close()
  }
})
