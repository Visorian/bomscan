import { execFileSync } from 'node:child_process'
import { readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { setImmediate } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeAll, beforeEach, expect, it } from 'vitest'

import { parse } from '../shared/json.ts'
import { runtimePackages } from './bun-lock.ts'
import { openDatabase } from './database.ts'
import { repositoryDockerfiles } from './dockerfiles.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import {
  commitHead,
  lockfileAtBuild,
  lockfilePackages,
  recordBuiltCommit,
  refreshAt,
  refreshLockfiles,
  storedLockfiles,
} from './lockfile-collector.ts'
import type { Collector, RepositoryReport } from './lockfile-collector.ts'
import { blobText, lockfileContext, repositoryState, workflowTexts } from './lockfile-store.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'

// Recorded by scripts/record-lockfiles.ts; the commits below are the ones it names.
const token = 'replayed-personal-access-token'
const fixtures = new URL('fixtures/github/lockfiles.json', import.meta.url)
const pnpmV6 = new URL('fixtures/lockfiles/pnpm-v6/pnpm-lock.yaml.fixture', import.meta.url)
const root = fileURLToPath(new URL('..', import.meta.url))
const repositories = [
  'antfu-collective/ni',
  'elysiajs/elysia',
  'junegunn/fzf',
  'anomalyco/opentui',
  'vitejs/create-vite-app',
]
const merge = {
  commit: '767bad1b979fce70b434763501a2523fd2e0fb9f',
  parent: 'be31c273d62fda7c3e4e71815b3becd9bdae5996',
}
const conflict = {
  bad: '9dd3739bd0b5349250d10f5fc9f7a7f25bbff919',
  good: '9a2d768567dc70ee7d59a0aaf85d2c479928e920',
  repository: 'dimdengd/ultimate-ws',
}
const commitSha = /^[\da-f]{40}$/u
const storedOutcome = /^stored/u
const V6_PACKAGE = /^ {2}\/(?<key>.+):$/u
const V6_DEV = /^ {4}dev: (?<dev>true|false)$/u
const empty = 'osv-scanner 2.8.1 could not read test/fixtures/lockfile/npm/package-lock.json'

let scanner: OsvScanner
let directory = ''
let database: Database

beforeAll(async () => {
  scanner = await provideOsvScanner(join(root, '.data', 'tools'))
}, 300_000)

beforeEach(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-lockfiles-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
})

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

/** A collector reading the recordings, and every URL it requested. */
async function collector(): Promise<{ collector: Collector; requested: string[] }> {
  const recordings = parseRecordings(parse(await readFile(fixtures, 'utf8')))
  const replay = replayGitHub(recordings, token)
  const requested: string[] = []
  const github = new GitHub({ auth: 'token', personalAccessToken: token }, async (input, init) => {
    requested.push(input instanceof Request ? input.url : String(input))
    return await replay(input, init)
  })
  return { collector: { database, github, scanner }, requested }
}

/** Each lockfile path's status and package count, or problem. */
function outcomes(report: RepositoryReport): Record<string, string> {
  return Object.fromEntries(
    report.lockfiles.map((lockfile) => [
      lockfile.path,
      `${lockfile.status} ${lockfile.packages ?? '-'}${lockfile.problem === null ? '' : `: ${lockfile.problem.slice(0, empty.length)}`}`,
    ]),
  )
}

it('overlaps independent workflow downloads, keeping every path and fetching each blob once', async () => {
  const shas = ['a', 'b', 'a', 'c', 'd', 'e', 'f']
  const tree = shas.map((sha, index) => ({
    path: `.github/workflows/${index}.yml`,
    sha,
    size: 1,
    type: 'blob',
  }))
  const downloads: string[] = []
  let active = 0
  let peak = 0
  const github = new GitHub({ auth: 'token', personalAccessToken: token }, async (input) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    if (url.pathname.includes('/git/trees/')) {
      return Response.json({ tree, truncated: false })
    }
    const sha = url.pathname.slice(-1)
    downloads.push(sha)
    active += 1
    peak = Math.max(peak, active)
    await setImmediate()
    active -= 1
    return Response.json({ content: Buffer.from(sha).toString('base64'), encoding: 'base64' })
  })
  await refreshAt({ database, github, scanner }, 'test/repo', 'main', { commit: 'one', tree: 't' })
  expect(peak).toBeGreaterThan(1)
  expect(peak).toBeLessThanOrEqual(4)
  expect(downloads.toSorted()).toStrictEqual([...new Set(shas)])
  await expect(workflowTexts(database, 'test/repo')).resolves.toStrictEqual(shas)
})

it('stores every package of each public lockfile, and reads no file again without a new commit', async () => {
  const { collector: reader, requested } = await collector()
  const reports = await refreshLockfiles(reader, repositories)
  // Counts from the lockfiles themselves: jq over bun.lock (trailing commas removed, unique
  // `.packages[][0]`) and package-lock.json (unique name@version of `.packages`), yq over
  // pnpm-lock.yaml (`.packages | keys`) and Cargo.lock (`.package` with a `source`, so without the
  // workspace's own crates), `go mod edit -json` (Require), Bundler's LockfileParser (specs) and the
  // `name@version` entries of yarn.lock.
  expect(
    reports.map((report) => [report.repository, report.status, outcomes(report)]),
  ).toStrictEqual([
    [
      'antfu-collective/ni',
      'refreshed',
      {
        'pnpm-lock.yaml': 'stored 522',
        'test/fixtures/catalog/pnpm-default-only/pnpm-lock.yaml': 'stored 0',
        'test/fixtures/catalog/pnpm/pnpm-lock.yaml': 'stored 0',
        'test/fixtures/lockfile/bun/bun.lockb':
          'unsupported -: osv-scanner 2.8.1 has no extractor for bun.lockb.',
        'test/fixtures/lockfile/deno/deno.lock':
          'unsupported -: osv-scanner 2.8.1 has no extractor for deno.lock.',
        'test/fixtures/lockfile/npm/package-lock.json': `unreadable -: ${empty}`,
        'test/fixtures/lockfile/pnpm-rush/common/config/rush/pnpm-lock.yaml': 'stored 0',
        'test/fixtures/lockfile/pnpm/pnpm-lock.yaml': 'stored 0',
        'test/fixtures/lockfile/pnpm@6/pnpm-lock.yaml': 'stored 0',
        'test/fixtures/lockfile/yarn/yarn.lock': 'stored 0',
        'test/fixtures/lockfile/yarn@berry/yarn.lock': 'stored 0',
      },
    ],
    [
      'elysiajs/elysia',
      'refreshed',
      {
        'bun.lock': 'stored 287',
        'test/cloudflare/package-lock.json': 'stored 58',
        'test/node/cjs/bun.lockb':
          'unsupported -: osv-scanner 2.8.1 has no extractor for bun.lockb.',
        // Only a link to the repository itself.
        'test/node/cjs/pnpm-lock.yaml': 'stored 0',
        'test/node/esm/bun.lockb':
          'unsupported -: osv-scanner 2.8.1 has no extractor for bun.lockb.',
        'test/node/esm/pnpm-lock.yaml': 'stored 0',
      },
    ],
    ['junegunn/fzf', 'refreshed', { 'Gemfile.lock': 'stored 15', 'go.mod': 'stored 11' }],
    [
      'anomalyco/opentui',
      'refreshed',
      {
        'bun.lock': 'stored 673',
        'packages/rust/Cargo.lock': 'stored 204',
        'packages/solid/examples/.plugin/bun.lock': 'stored 75',
      },
    ],
    ['vitejs/create-vite-app', 'refreshed', { 'yarn.lock': 'stored 6' }],
  ])
  expect(reports.every((report) => commitSha.test(report.commit ?? ''))).toBe(true)

  const opentui = await storedLockfiles(database, 'anomalyco/opentui')
  const elysia = await storedLockfiles(database, 'elysiajs/elysia')
  const bunLocks = [...opentui, ...elysia].filter((lockfile) => lockfile.path.endsWith('bun.lock'))
  expect(bunLocks).toHaveLength(3)
  const contents = await Promise.all(
    bunLocks.map(async (lockfile) => (await blobText(database, lockfile.blobSha ?? '')) ?? ''),
  )
  for (const [index, lockfile] of bunLocks.entries()) {
    const content = contents[index] ?? ''
    const runtime = lockfile.packages.filter((found) => found.scope === 'runtime')
    expect(new Set(runtime.map((found) => `${found.name}@${found.version}`))).toStrictEqual(
      runtimePackages(content),
    )
    // Each package names the workspaces that install it; runtime means one needs it to run.
    for (const found of lockfile.packages.filter((entry) => entry.scope !== null)) {
      expect(Object.values(found.workspaces ?? {}).includes('runtime')).toBe(
        found.scope === 'runtime',
      )
    }
  }
  const workspaceRoot = opentui.find((lockfile) => lockfile.path === 'bun.lock')
  const own =
    workspaceRoot?.packages.filter((found) => found.version.startsWith('workspace:')) ?? []
  // The repository's own workspaces keep the scanner's identity but get no purl or scope.
  expect(own.map((found) => [found.name, found.purl, found.scope])).toHaveLength(11)
  expect(own.every((found) => found.purl === null && found.scope === null)).toBe(true)
  // A runtime dependency of the Solid workspaces that others only need for development.
  const solid = workspaceRoot?.packages.find((found) => found.name === 'solid-js')
  expect(solid).toStrictEqual({
    ecosystem: 'npm',
    name: 'solid-js',
    purl: 'pkg:npm/solid-js@1.9.16',
    scope: 'runtime',
    version: '1.9.16',
    workspaces: {
      'packages/keymap': 'dev',
      'packages/qrcode': 'dev',
      'packages/solid': 'runtime',
      'packages/solid/examples': 'runtime',
      'packages/ssh': 'dev',
    },
  })
  const cloudflare = elysia.find(
    (lockfile) => lockfile.path === 'test/cloudflare/package-lock.json',
  )
  // jq: entries of `.packages` with `dev` or `devOptional`.
  expect(cloudflare?.packages.filter((found) => found.scope === 'dev')).toHaveLength(52)

  // What `pnpm@11.20.0 install --prod --frozen-lockfile --ignore-scripts` put in node_modules/.pnpm
  // for ni at the recorded commit, with its package.json and pnpm-workspace.yaml; the other 516
  // packages only devDependencies bring in.
  const ni = (await storedLockfiles(database, 'antfu-collective/ni')).find(
    (lockfile) => lockfile.path === 'pnpm-lock.yaml',
  )
  const niPackages = ni?.packages ?? []
  expect(
    niPackages
      .filter((found) => found.scope === 'runtime')
      .map((found) => `${found.name}@${found.version}`)
      .toSorted(),
  ).toStrictEqual([
    'fdir@6.5.0',
    'fzf@0.5.2',
    'package-manager-detector@1.8.0',
    'picomatch@4.0.5',
    'tinyexec@1.3.0',
    'tinyglobby@0.2.17',
  ])
  expect(niPackages.filter((found) => found.scope === 'dev')).toHaveLength(516)
  expect(
    (await lockfileContext(database, 'antfu-collective/ni', 'pnpm-lock.yaml')).map(
      (file) => file.path,
    ),
  ).toStrictEqual(['package.json'])

  expect(
    (await lockfileContext(database, 'anomalyco/opentui', 'bun.lock')).map((file) => file.path),
  ).toStrictEqual([
    'package.json',
    'packages/core/bunfig.toml',
    'packages/core/package.json',
    'packages/examples/package.json',
    'packages/keymap/package.json',
    'packages/native/package.json',
    'packages/qrcode/package.json',
    'packages/react/package.json',
    'packages/solid/bunfig.toml',
    'packages/solid/examples/package.json',
    'packages/solid/package.json',
    'packages/ssh/package.json',
    'packages/three/package.json',
    'packages/web/package.json',
  ])

  requested.length = 0
  const again = await refreshLockfiles(reader, repositories)
  // Only each repository's metadata and branch head are read.
  expect(requested.map((url) => new URL(url).pathname.split('/').slice(4).join('/'))).toStrictEqual(
    reports.flatMap((report) => ['', `branches/${report.branch ?? ''}`]),
  )
  expect(again.map((report) => report.status)).toStrictEqual(repositories.map(() => 'unchanged'))
  expect(again.map((report) => outcomes(report))).toStrictEqual(
    reports.map((report) =>
      Object.fromEntries(
        Object.entries(outcomes(report)).map(([path, outcome]) => [
          path,
          outcome.replace(storedOutcome, 'unchanged'),
        ]),
      ),
    ),
  )
}, 120_000)

it('moves every snapshot to a new commit with the same tree without reading anything', async () => {
  const { collector: reader, requested } = await collector()
  const parent = await commitHead(reader.github, 'elysiajs/elysia', merge.parent)
  const head = await commitHead(reader.github, 'elysiajs/elysia', merge.commit)
  expect(head.tree).toBe(parent.tree)
  await refreshAt(reader, 'elysiajs/elysia', 'main', parent)
  const before = await storedLockfiles(database, 'elysiajs/elysia')

  requested.length = 0
  const report = await refreshAt(reader, 'elysiajs/elysia', 'main', head)
  expect(requested).toStrictEqual([])
  expect(report.status).toBe('unchanged')
  const after = await storedLockfiles(database, 'elysiajs/elysia')
  expect(after.map((lockfile) => lockfile.commit ?? lockfile.problemCommit)).toStrictEqual(
    before.map(() => merge.commit),
  )
  expect(after.map((lockfile) => lockfile.packages)).toStrictEqual(
    before.map((lockfile) => lockfile.packages),
  )
}, 60_000)

it('keeps peer evidence with its pnpm snapshot and retries missing manifests without blocking Dockerfiles', async () => {
  const repository = 'antfu-collective/ni'
  const { collector: reader } = await collector()
  await refreshLockfiles(reader, [repository])
  const path = 'pnpm-lock.yaml'
  const [previous] = await lockfileContext(database, repository, path)
  expect(previous?.path).toBe('package.json')
  const lock = (await storedLockfiles(database, repository)).find((file) => file.path === path)
  const github = new GitHub({ auth: 'token', personalAccessToken: token }, async (input) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    if (url.pathname.includes('/git/trees/')) {
      const broken = url.pathname.endsWith('/broken')
      const workflow = url.pathname.endsWith('/workflow')
      return Response.json({
        tree: [
          { path, sha: broken ? 'invalid' : lock?.blobSha, size: 12, type: 'blob' },
          {
            path: workflow ? '.github/workflows/test.yml' : 'package.json',
            sha: 'new',
            size: 12,
            type: 'blob',
          },
          { path: 'Dockerfile', sha: 'docker', size: 12, type: 'blob' },
        ],
        truncated: false,
      })
    }
    if (url.pathname.endsWith('/new')) {
      return new Response('Missing', { status: 404 })
    }
    return Response.json({
      content: Buffer.from('not: [yaml').toString('base64'),
      encoding: 'base64',
    })
  })
  const update = async (tree: string) =>
    await refreshAt({ database, github, scanner }, repository, 'main', { commit: tree, tree })
  expect((await update('broken')).lockfiles[0]?.status).toBe('unreadable')
  await expect(lockfileContext(database, repository, path)).resolves.toStrictEqual([previous])
  await expect(update('workflow')).rejects.toThrow('GitHub 404')
  await expect(lockfileContext(database, repository, path)).resolves.toStrictEqual([])
  expect((await update('recovered')).problem).toBeNull()
  await expect(lockfileContext(database, repository, path)).resolves.toStrictEqual([])
  const state = await repositoryState(database, repository)
  expect(state?.tree).toBeNull()
  expect(state?.treeProblem).toContain('peer')
  await expect(repositoryDockerfiles(database, repository)).resolves.toMatchObject([
    { path: 'Dockerfile' },
  ])
}, 60_000)

it('reports a lockfile left with merge conflict markers by its path and keeps the snapshot before it', async () => {
  const { collector: reader } = await collector()
  const { repository } = conflict
  await refreshAt(
    reader,
    repository,
    'main',
    await commitHead(reader.github, repository, conflict.good),
  )
  const [good] = await storedLockfiles(database, repository)
  expect(good?.packages).toHaveLength(4)

  const report = await refreshAt(
    reader,
    repository,
    'main',
    await commitHead(reader.github, repository, conflict.bad),
  )
  expect(report.lockfiles).toStrictEqual([
    {
      packages: 4,
      path: 'package-lock.json',
      problem:
        "osv-scanner 2.8.1 could not read package-lock.json: Error running javascript/packagelockjson extractor: package-lock.json: could not extract: invalid character '<' looking for beginning of object key string",
      status: 'unreadable',
    },
  ])
  const [kept] = await storedLockfiles(database, repository)
  expect(kept).toStrictEqual({
    ...good,
    problem: report.lockfiles[0]?.problem,
    problemCommit: conflict.bad,
  })
  await recordBuiltCommit(reader, repository, conflict.bad, report)
  await expect(lockfileAtBuild(database, repository, 'package-lock.json')).resolves.toMatchObject({
    commit: conflict.bad,
    status: 'unknown',
  })
}, 60_000)

it('keeps the lockfiles of a scanned build, reusing stored ones, and reports an unreadable build as unknown', async () => {
  const { collector: reader, requested } = await collector()
  const [branch] = await refreshLockfiles(reader, ['elysiajs/elysia'])
  const head = branch?.commit ?? ''
  await expect(lockfileAtBuild(database, 'elysiajs/elysia', 'bun.lock')).resolves.toStrictEqual({
    commit: null,
    problem: 'No scanned build was named for this repository.',
    status: 'unknown',
  })

  requested.length = 0
  const atHead = await recordBuiltCommit(reader, 'elysiajs/elysia', head, branch)
  expect(requested).toHaveLength(0)
  expect(atHead.status).toBe('available')
  await expect(lockfileAtBuild(database, 'elysiajs/elysia', 'bun.lock')).resolves.toMatchObject({
    commit: head,
    status: 'available',
  })
  await expect(
    lockfileAtBuild(database, 'elysiajs/elysia', 'test/node/cjs/bun.lockb'),
  ).resolves.toMatchObject({ commit: head, status: 'unknown' })

  requested.length = 0
  const older = await recordBuiltCommit(reader, 'elysiajs/elysia', merge.parent, branch)
  expect(requested.filter((url) => url.includes('/git/blobs/'))).toHaveLength(1)
  expect(older).toMatchObject({ commit: merge.parent, status: 'available' })
  const built = await lockfileAtBuild(database, 'elysiajs/elysia', 'bun.lock')
  expect(built).toMatchObject({ commit: merge.parent, status: 'available' })
  expect(built.status === 'available' ? built.packages : []).toHaveLength(287)
  await expect(
    lockfileAtBuild(database, 'elysiajs/elysia', 'test/node/cjs/bun.lockb'),
  ).resolves.toStrictEqual({
    commit: merge.parent,
    problem: 'osv-scanner 2.8.1 has no extractor for bun.lockb.',
    status: 'unknown',
  })
  await expect(lockfileAtBuild(database, 'elysiajs/elysia', 'yarn.lock')).resolves.toStrictEqual({
    commit: merge.parent,
    status: 'absent',
  })

  const missing = '0000000000000000000000000000000000000000'
  const unknown = {
    commit: missing,
    problem: `GitHub has no commit ${missing} in elysiajs/elysia.`,
    status: 'unknown',
  }
  await expect(recordBuiltCommit(reader, 'elysiajs/elysia', missing)).resolves.toStrictEqual(
    unknown,
  )
  await expect(lockfileAtBuild(database, 'elysiajs/elysia', 'bun.lock')).resolves.toStrictEqual(
    unknown,
  )
  // The branch snapshot is untouched.
  const [lockfile] = await storedLockfiles(database, 'elysiajs/elysia')
  expect(lockfile).toMatchObject({ commit: head, path: 'bun.lock', problem: null })
  expect(lockfile?.packages).toHaveLength(287)
}, 60_000)

it('marks pnpm v6 packages runtime or dev through the importers, as the lockfile flags them', async () => {
  // alex8088/quick-start at c41f968 (MIT): five importers, one of them the dev-only root.
  const content = await readFile(pnpmV6, 'utf8')
  // pnpm 6 also writes each package's scope: `dev: false` runtime, `dev: true` dev, none for both.
  const flagged = new Map<string, string>()
  let key = ''
  for (const line of content.split('\n')) {
    key = V6_PACKAGE.exec(line)?.groups?.['key'] ?? key
    const dev = V6_DEV.exec(line)?.groups?.['dev']
    if (key !== '' && dev !== undefined) {
      flagged.set(key, dev === 'true' ? 'dev' : 'runtime')
    }
  }
  const packages = await lockfilePackages(scanner, 'pnpm-lock.yaml', content)
  expect(packages).toHaveLength(125)
  expect(
    Object.fromEntries(
      packages.map((found) => [
        `${found.name}@${found.version}`,
        flagged.get(`${found.name}@${found.version}`) ?? 'runtime',
      ]),
    ),
  ).toStrictEqual(
    Object.fromEntries(packages.map((found) => [`${found.name}@${found.version}`, found.scope])),
  )
  expect(packages.filter((found) => found.scope === 'runtime')).toHaveLength(7)
})
