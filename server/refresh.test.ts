import { createHash } from 'node:crypto'
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import { engineFromEnvironment } from './computed-engine.ts'
import type { ComputedEngine } from './computed-engine.ts'
import { createFixtureRepository } from './computed-fixture.ts'
import { saveComputedChoice } from './computed-sboms.ts'
import { openDatabase } from './database.ts'
import { repositoryFindings } from './findings.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import type { Recording } from './github-replay.ts'
import { GitHub } from './github.ts'
import type { PublicToken } from './github.ts'
import { COMPUTED } from './image-artifacts.ts'
import { imageInventory } from './image-inventory.ts'
import { importTarget } from './import-targets.ts'
import { lockfileCoverage, saveLockfileRead } from './lockfile-coverage.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { Refresher, refresh, refreshRepositories } from './refresh.ts'
import { reportedRepositories } from './repository-store.ts'
import { createSettingsService } from './settings.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const token = 'replayed-personal-access-token'
const computedRepo = 'visorian/bomscan'
const unrelatedRepo = 'darkroomengineering/satus'
const TEST_TIMEOUT = 60_000
const PID = /^\d+$/u
// Reading `/proc/<pid>/cmdline` of a stopped process fails either way, depending on its reaping.
const GONE = /ENOENT|ESRCH/u

let directory = ''
let database: Database
let scanner: OsvScanner
let advisoriesDir = ''
let recordedDocument = ''
let recordedReceipt = ''

function fixture(path: string): string {
  return fileURLToPath(new URL(`fixtures/${path}`, import.meta.url))
}

function recordedGet(path: string, body: unknown, status = 200): Recording {
  return {
    request: {
      body: null,
      identity: 'token',
      method: 'GET',
      url: `https://api.github.com${path}`,
    },
    response: {
      body,
      link: null,
      location: null,
      status,
    },
  }
}

async function sha256(path: string): Promise<string> {
  return createHash('sha256')
    .update(await readFile(path))
    .digest('hex')
}

async function processesWith(...parts: string[]): Promise<number[]> {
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

/**
 * A stand-in osv-scanner that runs the real one, except that a run with `trigger` among its
 * arguments writes its pid to `started` and then only sleeps, as a slow run can.
 */
async function createSlowScanner(trigger: string): Promise<{ path: string; started: string }> {
  const started = join(directory, 'scanner-started')
  const path = join(directory, 'slow-osv-scanner')
  await writeFile(
    path,
    `#!/usr/bin/env bash
if [[ " $* " == *" ${trigger} "* ]]; then
  echo $$ > ${JSON.stringify(started)}
  exec sleep 300
fi
exec ${JSON.stringify(scanner.path)} "$@"
`,
    'utf8',
  )
  await chmod(path, 0o755)
  return { path, started }
}

/** The pid of the stand-in scanner's run, once it has replaced itself with `sleep`. */
async function sleepingScanner(started: string): Promise<string> {
  return await vi.waitFor(
    async () => {
      const written = (await readFile(started, 'utf8')).trim()
      expect(written).toMatch(PID)
      await expect(readFile(`/proc/${written}/cmdline`, 'utf8')).resolves.toContain('sleep')
      return written
    },
    { interval: 25, timeout: 30_000 },
  )
}

/**
 * Builds a controllable fake bomscan-engine + matching pinned Syft fixture so refresh scheduling
 * can hold a computed build open and verify cancellation without running containers.
 */
async function createControllableEngine(
  workDir: string,
  gitSource: string,
  options: { readonly startedFile: string; readonly releaseFile: string },
): Promise<ComputedEngine> {
  const syftPath = join(workDir, 'fake-syft')
  await writeFile(syftPath, '#!/usr/bin/env bash\nexit 0\n', 'utf8')
  await chmod(syftPath, 0o755)
  const syftDigest = await sha256(syftPath)

  const rawPin = await readFile(join(root, 'tools/syft.json'), 'utf8')
  const pin = fields(parse(rawPin))
  const upstream = fields(pin.get('upstream'))
  const pinPath = join(workDir, 'syft.json')
  await writeFile(
    pinPath,
    rawPin.replace(string(upstream.get('executableSha256')), syftDigest),
    'utf8',
  )

  const sbomSource = join(workDir, 'fixture-sbom.cdx.json')
  const receiptSource = join(workDir, 'fixture-receipt.json')
  await writeFile(sbomSource, recordedDocument, 'utf8')
  await writeFile(receiptSource, recordedReceipt, 'utf8')

  const enginePath = join(workDir, 'fake-engine')
  const script = `#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "version" ]]; then
  echo "0.1.0-test"
  exit 0
fi
if [[ "\${1:-}" == "check-namespaces" ]]; then
  exit 0
fi
out=""
prev=""
for arg in "$@"; do
  if [[ "$prev" == "--output" ]]; then
    out="$arg"
  fi
  prev="$arg"
done
touch ${JSON.stringify(options.startedFile)}
while [[ ! -f ${JSON.stringify(options.releaseFile)} ]]; do
  sleep 0.05
done
mkdir -p "$out"
cp ${JSON.stringify(sbomSource)} "$out/sbom.cdx.json"
cp ${JSON.stringify(receiptSource)} "$out/receipt.json"
cat "$out/receipt.json"
`
  await writeFile(enginePath, script, 'utf8')
  await chmod(enginePath, 0o755)

  return {
    cache: join(workDir, 'engine-cache'),
    executable: enginePath,
    remote: () => `file://${gitSource}`,
    syft: syftPath,
    syftPin: pinPath,
    timeout: 60_000,
  }
}

function repoRecordings(repo: string, commit: string, truncated = false): Recording[] {
  const treeSha = 'b'.repeat(40)
  return [
    recordedGet('/user/repos?per_page=100&sort=full_name', [
      {
        full_name: repo,
        owner: { login: repo.slice(0, repo.indexOf('/')) },
        private: false,
      },
    ]),
    recordedGet(`/repos/${repo}`, {
      default_branch: 'main',
      full_name: repo,
      private: false,
    }),
    recordedGet(`/repos/${repo}/branches/main`, {
      commit: { commit: { tree: { sha: treeSha } }, sha: commit },
      name: 'main',
    }),
    recordedGet(`/repos/${repo}/git/trees/${treeSha}?recursive=1`, {
      sha: treeSha,
      tree: [
        { path: 'Dockerfile', sha: 'c'.repeat(40), size: 64, type: 'blob' },
        { path: 'package.json', sha: 'd'.repeat(40), size: 64, type: 'blob' },
      ],
      truncated,
    }),
    recordedGet(`/repos/${repo}/branches/security-fixes%2Fbun`, { message: 'Not Found' }, 404),
    recordedGet(`/repos/${repo}/actions/artifacts?name=bomscan-sboms.json&per_page=100`, {
      artifacts: [],
      total_count: 0,
    }),
  ]
}

function bomscanRecordings(commit: string): Recording[] {
  return repoRecordings(computedRepo, commit)
}

async function createCombinedGitHub(commit: string): Promise<GitHub> {
  const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
  const baseRecordings: Recording[] = parseRecordings(parse(refreshText))
  const replay = replayGitHub([...baseRecordings, ...bomscanRecordings(commit)], token)
  return new GitHub({ auth: 'token', personalAccessToken: token }, replay)
}

beforeAll(async () => {
  scanner = await provideOsvScanner(join(root, '.data', 'tools'))
  const data = fields(parse(await readFile(fixture('computed/brace-expansion.json'), 'utf8')))
  recordedDocument = string(data.get('document'))
  recordedReceipt = string(data.get('receipt'))
}, TEST_TIMEOUT)

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'bomscan-refresh-test-'))
  database = await openDatabase(join(directory, 'bomscan.db'))
  advisoriesDir = join(directory, 'advisories')
  const advisories = fields(parse(await readFile(fixture('osv/advisories.json'), 'utf8')))
  await writeAdvisoryDatabase(advisoriesDir, array(advisories.get('records')), ['npm'])
})

afterEach(async () => {
  vi.unstubAllEnvs()
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

it('blocks browser builds when GitHub truncates the Dockerfile listing', async () => {
  const engine: ComputedEngine = {
    ...engineFromEnvironment(root, directory),
    browserGuest: {
      distro: { image: 'debian', sha256: 'd'.repeat(64) },
      kernel: { sha256: '1'.repeat(64) },
      name: 'unkernel',
      sdk: { version: 'test' },
    },
    runtime: 'unkernel',
  }
  await saveComputedChoice(
    database,
    computedRepo,
    { directories: [], enabled: true, excluded: [] },
    engine,
  )
  const github = new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(repoRecordings(computedRepo, 'a'.repeat(40), true), token),
  )
  try {
    const report = await refreshRepositories(
      database,
      github,
      { ...scanner, advisoryDatabase: advisoriesDir },
      [computedRepo],
      null,
      () => true,
      engine,
    )
    const computed = report.collected[0]?.images?.computed
    expect(computed?.status).toBe('failed')
    expect(computed?.problem).toContain('GitHub truncated the tree')
  } finally {
    github.close()
  }
})

it(
  'keeps unrelated lockfile collection and OSV matching moving while a computed build runs, then matches the completed build',
  async () => {
    const gitSource = join(directory, 'git-source')
    const commit = await createFixtureRepository(gitSource)
    await saveComputedChoice(database, computedRepo, {
      directories: [],
      enabled: true,
      excluded: [],
    })

    const startedFile = join(directory, 'build-started')
    const releaseFile = join(directory, 'build-release')
    const engine = await createControllableEngine(directory, gitSource, {
      releaseFile,
      startedFile,
    })
    const github = await createCombinedGitHub(commit)
    const offlineScanner = { ...scanner, advisoryDatabase: advisoriesDir }

    try {
      const running = refreshRepositories(
        database,
        github,
        offlineScanner,
        [computedRepo, unrelatedRepo],
        null,
        () => true,
        engine,
      )

      // Wait until the first repository's computed build is actively running and held open.
      await vi.waitFor(
        async () => {
          await expect(readFile(startedFile)).resolves.toBeDefined()
        },
        { interval: 25, timeout: 15_000 },
      )

      // While computedRepo is still blocked, unrelatedRepo's lockfiles AND OSV findings must
      // already be saved in the database.
      await vi.waitFor(
        async () => {
          const findings = await repositoryFindings(database, unrelatedRepo)
          expect(findings.findings.map((entry) => entry.advisory)).toContain('GHSA-g3hv-75wg-m249')
        },
        { interval: 25, timeout: 15_000 },
      )
      // Verify computedRepo has NOT finished yet while unrelatedRepo was already matched.
      expect((await imageInventory(database, computedRepo)).inventory).toBeNull()

      // Release the computed build and verify the completed refresh saves and matches it.
      await writeFile(releaseFile, 'go\n', 'utf8')
      const report = await running

      expect(report.collected.map((entry) => entry.repository)).toStrictEqual([
        computedRepo,
        unrelatedRepo,
      ])
      expect(report.collected[0]?.images?.computed).toStrictEqual({
        problem: null,
        status: 'computed',
      })
      expect(report.collected[0]?.build).toMatchObject({ commit, status: 'available' })

      const savedInventory = await imageInventory(database, computedRepo)
      expect(savedInventory.stale).toBe(false)
      expect(savedInventory.inventory?.contract).toBe(COMPUTED)
      expect(savedInventory.inventory?.build?.sha).toBe(commit)

      const computedFindings = await repositoryFindings(database, computedRepo)
      expect(computedFindings.findings.length).toBeGreaterThan(0)
      expect(
        computedFindings.findings.every((finding) =>
          finding.locations.some((place) => place.kind === 'image' && place.path === 'bomscan'),
        ),
      ).toBe(true)
    } finally {
      try {
        await writeFile(releaseFile, 'cleanup\n', 'utf8')
      } catch {
        // Ignore cleanup failure if temp dir is already removed.
      }
      github.close()
    }
  },
  TEST_TIMEOUT,
)

it(
  'stops an in-flight computed build on cancellation and waits for process and checkout cleanup during shutdown',
  async () => {
    const gitSource = join(directory, 'git-cancel')
    const commit = await createFixtureRepository(gitSource)
    await saveComputedChoice(database, computedRepo, {
      directories: [],
      enabled: true,
      excluded: [],
    })

    const temporary = join(directory, 'tmp')
    await mkdir(temporary)
    vi.stubEnv('TMPDIR', temporary)

    const startedFile = join(directory, 'cancel-started')
    const releaseFile = join(directory, 'cancel-release')
    const engine = await createControllableEngine(directory, gitSource, {
      releaseFile,
      startedFile,
    })

    const offlineScanner = { ...scanner, advisoryDatabase: advisoriesDir }
    const refreshRecordings = parseRecordings(
      parse(await readFile(fixture('github/refresh.json'), 'utf8')),
    )
    const combinedReplay = replayGitHub([...refreshRecordings, ...bomscanRecordings(commit)], token)

    const refresher = new Refresher({
      database,
      engine,
      request: combinedReplay,
      scanner: async () => await Promise.resolve(offlineScanner),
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
        selection: () => ({ owners: [], repositories: [computedRepo.toLowerCase()] }),
      },
    })

    expect(refresher.start('api')).toBe(true)
    await vi.waitFor(
      async () => {
        await expect(readFile(startedFile)).resolves.toBeDefined()
      },
      { interval: 25, timeout: 15_000 },
    )

    const active = refresher.status().running
    // Shutdown cancels the in-flight computed build and waits until process & checkout are gone.
    await refresher.close()

    expect(active?.building).toContain(computedRepo)
    expect(active?.building).toContain('bomscan-engine')
    expect(refresher.status().running).toBeNull()
    const checkouts = (await readdir(temporary)).filter((name) =>
      name.startsWith('bomscan-computed-'),
    )
    expect(checkouts).toStrictEqual([])
    await expect(processesWith(engine.executable)).resolves.toStrictEqual([])
  },
  TEST_TIMEOUT,
)

it(
  'keeps opted-in repositories with unchanged inventories matching immediately while deferring only repos that need a build',
  async () => {
    const unchangedOptedInRepo = 'visorian/unchanged-app'
    const secondBuildRepo = 'visorian/second-app'
    const gitSource = join(directory, 'git-deferred')
    const commit = await createFixtureRepository(gitSource)
    await saveComputedChoice(database, computedRepo, {
      directories: [],
      enabled: true,
      excluded: [],
    })
    await saveComputedChoice(database, unchangedOptedInRepo, {
      directories: [],
      enabled: true,
      excluded: [],
    })
    await saveComputedChoice(database, secondBuildRepo, {
      directories: [],
      enabled: true,
      excluded: [],
    })

    const startedFile = join(directory, 'defer-started')
    const releaseFile = join(directory, 'defer-release')
    const engine = await createControllableEngine(directory, gitSource, {
      releaseFile,
      startedFile,
    })
    const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
    const baseRecordings: Recording[] = parseRecordings(parse(refreshText))
    const replay = replayGitHub(
      [
        ...baseRecordings,
        ...repoRecordings(computedRepo, commit),
        ...repoRecordings(unchangedOptedInRepo, commit),
        ...repoRecordings(secondBuildRepo, commit),
      ],
      token,
    )
    const github = new GitHub({ auth: 'token', personalAccessToken: token }, replay)
    const offlineScanner = { ...scanner, advisoryDatabase: advisoriesDir }

    try {
      // Pre-populate unchangedOptedInRepo at `commit` so its next refresh is unchanged (ready),
      // then clear its matched findings by switching advisories or inspecting matchedAt after.
      await writeFile(releaseFile, 'seed\n', 'utf8')
      const seedReport = await refreshRepositories(
        database,
        github,
        offlineScanner,
        [unchangedOptedInRepo],
        null,
        () => true,
        engine,
      )
      expect(seedReport.collected[0]?.images?.computed.status).toBe('computed')
      const seededMatchedAt =
        (await repositoryFindings(database, unchangedOptedInRepo)).match.matchedAt ?? 0
      await rm(startedFile, { force: true })
      await rm(releaseFile, { force: true })

      // Refresh with computedRepo (needs build, held open), unchangedOptedInRepo (opted-in,
      // already current), secondBuildRepo (needs build, deferred), and unrelatedRepo (no images).
      const running = refreshRepositories(
        database,
        github,
        offlineScanner,
        [computedRepo, unchangedOptedInRepo, secondBuildRepo, unrelatedRepo],
        null,
        () => true,
        engine,
      )

      // Wait for computedRepo's build to be actively held open.
      await vi.waitFor(
        async () => {
          await expect(readFile(startedFile)).resolves.toBeDefined()
        },
        { interval: 25, timeout: 15_000 },
      )

      // Both unchangedOptedInRepo (despite having computed SBOMs enabled!) and unrelatedRepo
      // must settle and re-match immediately while computedRepo is still blocked.
      await vi.waitFor(
        async () => {
          const unchangedFindings = await repositoryFindings(database, unchangedOptedInRepo)
          expect(unchangedFindings.match.matchedAt ?? 0).toBeGreaterThan(seededMatchedAt)
          const unrelatedFindings = await repositoryFindings(database, unrelatedRepo)
          expect(unrelatedFindings.findings.map((entry) => entry.advisory)).toContain(
            'GHSA-g3hv-75wg-m249',
          )
        },
        { interval: 25, timeout: 15_000 },
      )
      // Neither computedRepo nor deferred secondBuildRepo has saved a new inventory yet.
      expect((await imageInventory(database, computedRepo)).inventory).toBeNull()
      expect((await imageInventory(database, secondBuildRepo)).inventory).toBeNull()

      await writeFile(releaseFile, 'go\n', 'utf8')
      const report = await running

      expect(report.collected.map((entry) => entry.repository)).toStrictEqual([
        computedRepo,
        unchangedOptedInRepo,
        secondBuildRepo,
        unrelatedRepo,
      ])
      expect(report.collected[0]?.images?.computed.status).toBe('computed')
      expect(report.collected[1]?.images?.computed.status).toBe('unchanged')
      expect(report.collected[2]?.images?.computed.status).toBe('computed')
      expect((await imageInventory(database, secondBuildRepo)).inventory?.contract).toBe(COMPUTED)
    } finally {
      try {
        await writeFile(releaseFile, 'cleanup\n', 'utf8')
      } catch {
        // Ignore cleanup failure if temp dir is already removed.
      }
      github.close()
    }
  },
  TEST_TIMEOUT,
)

it(
  'reports a repository whose collection throws and still collects and matches the others',
  async () => {
    const brokenRepo = unrelatedRepo
    const healthyRepo = 'linxule/mcp-music-studio'
    // A stored switch the parser refuses makes reading this repository's images throw.
    await database.run(
      'INSERT INTO computed_repositories VALUES (?, 1, ?, ?)',
      brokenRepo,
      'not json',
      '[]',
    )
    const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
    const replay = replayGitHub(parseRecordings(parse(refreshText)), token)
    const github = new GitHub({ auth: 'token', personalAccessToken: token }, replay)
    const offlineScanner = { ...scanner, advisoryDatabase: advisoriesDir }

    try {
      const report = await refreshRepositories(database, github, offlineScanner, [
        brokenRepo,
        healthyRepo,
      ])

      expect(report.collected.map((entry) => entry.repository)).toStrictEqual([
        brokenRepo,
        healthyRepo,
      ])
      expect(report.collected[0]?.problem).toStrictEqual(expect.stringContaining('JSON'))
      expect(report.collected[1]).toMatchObject({
        lockfiles: { status: 'refreshed' },
        problem: null,
      })
      expect(report.collected[1]?.images?.computed.status).toBe('off')
      const healthy = report.matched.find((state) => state.repository === healthyRepo)
      expect(healthy).toMatchObject({ error: null, summary: { lockfiles: 2 } })
    } finally {
      github.close()
    }
  },
  TEST_TIMEOUT,
)

it(
  'stops a running osv-scanner when a refresh is cancelled, long before the run would end',
  async () => {
    // Extracts lockfiles with the real scanner, but a match run only sleeps, as one against OSV can.
    const slowScanner = await createSlowScanner('--no-resolve')
    const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
    const replay = replayGitHub(
      [
        recordedGet('/user/repos?per_page=100&sort=full_name', [
          { full_name: unrelatedRepo, owner: { login: 'darkroomengineering' }, private: false },
        ]),
        ...parseRecordings(parse(refreshText)),
      ],
      token,
    )
    const refresher = new Refresher({
      database,
      request: replay,
      scanner: async () =>
        await Promise.resolve({ advisoryDatabase: advisoriesDir, path: slowScanner.path }),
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
        selection: () => ({ owners: [], repositories: [unrelatedRepo] }),
      },
    })

    expect(refresher.start('api')).toBe(true)
    const pid = await sleepingScanner(slowScanner.started)
    const active = refresher.status().running

    const stopping = Date.now()
    await refresher.close()

    expect(active?.activity).toMatchObject({
      repository: unrelatedRepo,
      step: 'Matching packages against OSV',
      current: 1,
      total: 1,
    })
    expect(Date.now() - stopping).toBeLessThan(10_000)
    await expect(readFile(`/proc/${pid}/cmdline`, 'utf8')).rejects.toThrow(GONE)
    expect(refresher.status().last?.problem).toStrictEqual(expect.stringContaining('abort'))
  },
  TEST_TIMEOUT,
)

it(
  'keeps the stored match of a repository whose match a cancelled refresh stopped',
  async () => {
    const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
    const replay = replayGitHub(parseRecordings(parse(refreshText)), token)
    const github = new GitHub({ auth: 'token', personalAccessToken: token }, replay)
    const offlineScanner = { ...scanner, advisoryDatabase: advisoriesDir }
    const slowScanner = await createSlowScanner('--no-resolve')
    const controller = new AbortController()

    try {
      await refreshRepositories(database, github, offlineScanner, [unrelatedRepo])
      const before = await repositoryFindings(database, unrelatedRepo)
      expect(before.match.error).toBeNull()
      expect(before.match.matchedAt).toBe(before.match.attemptedAt)
      expect(before.findings.map((entry) => entry.advisory)).toContain('GHSA-g3hv-75wg-m249')

      const running = refreshRepositories(
        database,
        github,
        { advisoryDatabase: advisoriesDir, path: slowScanner.path },
        [unrelatedRepo],
        null,
        () => true,
        null,
        controller.signal,
      )
      const pid = await sleepingScanner(slowScanner.started)
      controller.abort()

      await expect(running).rejects.toThrow('abort')
      await expect(readFile(`/proc/${pid}/cmdline`, 'utf8')).rejects.toThrow(GONE)
      await expect(repositoryFindings(database, unrelatedRepo)).resolves.toStrictEqual(before)
    } finally {
      controller.abort()
      github.close()
    }
  },
  TEST_TIMEOUT,
)

it(
  'keeps the stored lockfile collection outcome of a repository whose scan a cancelled refresh stopped',
  async () => {
    const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
    const replay = replayGitHub(parseRecordings(parse(refreshText)), token)
    const github = new GitHub({ auth: 'token', personalAccessToken: token }, replay)
    // Matching would run the real scanner; reading a lockfile only sleeps.
    const slowScanner = await createSlowScanner('--offline')
    const controller = new AbortController()
    await saveLockfileRead(database, unrelatedRepo, null)
    const before = await lockfileCoverage(database, unrelatedRepo)

    try {
      const running = refreshRepositories(
        database,
        github,
        { advisoryDatabase: advisoriesDir, path: slowScanner.path },
        [unrelatedRepo],
        null,
        () => true,
        null,
        controller.signal,
      )
      const pid = await sleepingScanner(slowScanner.started)
      controller.abort()

      await expect(running).rejects.toThrow('abort')
      await expect(readFile(`/proc/${pid}/cmdline`, 'utf8')).rejects.toThrow(GONE)
      await expect(lockfileCoverage(database, unrelatedRepo)).resolves.toStrictEqual(before)
    } finally {
      controller.abort()
      github.close()
    }
  },
  TEST_TIMEOUT,
)

it('uses the active PAT to check and refresh public picks without reading their Actions', async () => {
  const commit = 'a'.repeat(40)
  const reads = repoRecordings(unrelatedRepo, commit).filter(
    ({ request }) => request.url.includes('/repos/') && !request.url.includes('/actions/'),
  )
  const anonymous = reads.map(({ request, response }) => ({
    request: { ...request, identity: 'storage' as const },
    response,
  }))
  const request = vi.fn<typeof fetch>(replayGitHub(anonymous, token))
  const session = vi.fn<PublicToken>()
  const settings = await createSettingsService(database, directory, request, session)
  const selection = { owners: [], publicRepositories: [unrelatedRepo], repositories: [] }
  await settings.save({ revision: 0, section: 'selection', selection })
  const sources = {
    database,
    request,
    settings,
    scanner: async () => await Promise.resolve({ ...scanner, advisoryDatabase: advisoriesDir }),
  }
  const first = await refresh(sources, 'api')
  expect(first.problem).toBeNull()
  expect(first.collected).toMatchObject([
    {
      repository: unrelatedRepo,
      commit,
      problem: null,
      images: { error: null, computed: { status: 'off' } },
    },
  ])
  request.mockImplementation(replayGitHub([...bomscanRecordings(commit), ...reads], token))
  await settings.save({
    appId: '',
    auth: 'token',
    callbackUrl: '',
    clientId: '',
    personalAccessToken: token,
    revision: 1,
    section: 'github',
  })
  const publicOnly = await refresh(sources, 'api')
  expect(publicOnly.collected).toMatchObject([
    { repository: unrelatedRepo, commit, problem: null, images: { error: null } },
  ])
  session.mockReturnValue('public-session')
  request.mockImplementation(replayGitHub(reads, 'public-session'))
  await expect(refresh(sources, 'api')).resolves.toMatchObject({
    collected: [{ repository: unrelatedRepo, commit, problem: null }],
  })
  session.mockReturnValue(undefined)
  request.mockImplementation(replayGitHub([...bomscanRecordings(commit), ...reads], token))
  await settings.save({
    revision: 2,
    section: 'selection',
    selection: { owners: [], repositories: [] },
  })
  request.mockClear()
  await settings.save({
    revision: 3,
    section: 'selection',
    selection: { ...selection, repositories: [computedRepo] },
  })
  expect(
    request.mock.calls.some(
      ([url]) => url instanceof URL && url.pathname === `/repos/${unrelatedRepo}`,
    ),
  ).toBe(true)
  const mixed = await refresh(sources, 'api')
  expect(mixed.collected).toHaveLength(2)
  for (const repository of [computedRepo, unrelatedRepo]) {
    expect(mixed.collected.find((entry) => entry.repository === repository)).toMatchObject({
      commit,
      problem: null,
    })
  }
  expect(
    request.mock.calls.some(
      ([url]) => url instanceof URL && url.pathname.includes(`/repos/${unrelatedRepo}/actions/`),
    ),
  ).toBe(false)
})

it('uses the public sign-in for selection and refresh, rechecking visibility before reading files', async () => {
  const credential = 'replayed-public-login'
  const publicToken = () => credential
  const refreshText = await readFile(fixture('github/refresh.json'), 'utf8')
  const reads = parseRecordings(parse(refreshText)).filter(
    ({ request }) =>
      request.url.includes(`/repos/${unrelatedRepo}`) && !request.url.includes('/actions/'),
  )
  const request = replayGitHub(reads, credential)
  const settings = await createSettingsService(database, directory, request, publicToken)
  await settings.save({
    revision: 0,
    section: 'selection',
    selection: { owners: [], publicRepositories: [unrelatedRepo], repositories: [] },
  })
  const sources = {
    database,
    request,
    settings,
    scanner: async () => await Promise.resolve({ ...scanner, advisoryDatabase: advisoriesDir }),
  }
  await expect(refresh(sources, 'api')).resolves.toMatchObject({
    collected: [
      {
        images: { error: null },
        lockfiles: { lockfiles: [{ path: 'bun.lock', status: 'stored' }] },
        problem: null,
        repository: unrelatedRepo,
      },
    ],
  })

  const hidden = recordedGet(`/repos/${unrelatedRepo}`, {
    default_branch: 'main',
    full_name: unrelatedRepo,
    private: true,
  })
  const privateRequest = vi.fn<typeof fetch>(replayGitHub([hidden, ...reads], credential))
  const again = await refresh({ ...sources, request: privateRequest }, 'api')
  expect(again.collected[0]?.commit).toBeNull()
  expect(again.collected[0]?.problem).toContain('404')
  expect(privateRequest).toHaveBeenCalledTimes(1)
})

it('keeps the public sign-in out of checkouts, Actions and unverified repositories', async () => {
  const rejected = recordedGet(`/repos/${unrelatedRepo}`, {}, 401)
  const request = vi.fn<typeof fetch>(
    replayGitHub([...bomscanRecordings('a'.repeat(40)), rejected], token),
  )
  const publicToken = vi.fn<PublicToken>(() => token)
  const github = new GitHub({ auth: 'public', publicToken }, request)
  try {
    await github.get(`/repos/${computedRepo}`)
    await expect(github.contentsToken(computedRepo)).resolves.toBeNull()
    await expect(github.get(`/repos/${computedRepo}/actions/artifacts`)).rejects.toThrow(
      'verified public',
    )
    await expect(github.get(`/repos/${unrelatedRepo}/branches/main`)).rejects.toThrow(
      'verified public',
    )
    expect(request).toHaveBeenCalledTimes(1)
    await expect(github.get(`/repos/${unrelatedRepo}`)).rejects.toThrow('401')
    expect(publicToken).toHaveBeenLastCalledWith(token)
  } finally {
    github.close()
  }
})

it.each([computedRepo, unrelatedRepo])(
  'refreshes only %s without listing GitHub or touching other stored sources',
  async (repository) => {
    const commit = 'a'.repeat(40)
    const recordings = repoRecordings(repository, commit).filter(({ request }) =>
      request.url.includes('/repos/'),
    )

    const request = vi.fn<typeof fetch>(replayGitHub(recordings, token))
    // An imported target can share the GitHub repository's display name.
    await importTarget(
      { database, engine: engineFromEnvironment(root, directory) },
      { document: parse(recordedDocument), match: false, service: 'web', target: repository },
    )
    await saveLockfileRead(database, 'old/selection', 'Previous read failed')
    const refresher = new Refresher({
      database,
      request,
      scanner: async () => await Promise.resolve({ ...scanner, advisoryDatabase: advisoriesDir }),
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
        selection: () => ({
          owners: ['visorian'],
          publicRepositories: [unrelatedRepo],
          repositories: [],
        }),
      },
    })
    expect(refresher.start('api', repository)).toBe(true)
    await expect(refresher.settled()).resolves.toMatchObject({
      collected: [{ commit, problem: null, repository }],
      matched: [{ repository }],
      problem: null,
      repository,
    })
    for (const [url] of request.mock.calls) {
      expect(url instanceof Request ? url.url : String(url)).toContain(`/repos/${repository}`)
    }
    await expect(reportedRepositories(database)).resolves.toStrictEqual(
      [repository, 'old/selection', `import:${repository}`].toSorted(),
    )
  },
)
