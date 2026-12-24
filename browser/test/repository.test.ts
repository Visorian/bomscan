import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { githubSbom } from '../loader/repository.ts'

async function scan(sources: Record<string, string>, budget = 59) {
  let remaining = budget
  const tree = Object.entries(sources).map(([path, text], index) => ({
    path,
    type: 'blob',
    size: text.length,
    sha: index.toString(16).padStart(40, '0'),
  }))
  return await githubSbom(
    'sample/app',
    new AbortController().signal,
    () => {},
    async (url) => {
      if (remaining === 0) {
        return new Response(null, { status: 429 })
      }
      remaining -= 1
      if (url.endsWith('trees/HEAD?recursive=1')) {
        return Response.json({ truncated: false, tree })
      }
      const selected = tree.find(({ sha }) => url.endsWith(`/blobs/${sha}`))
      assert.ok(selected)
      return new Response(sources[selected.path], {
        headers: { 'x-ratelimit-remaining': String(remaining) },
      })
    },
  )
}

test('retains the lockfile path, scope and peer status of each occurrence of a package', async () => {
  const { coverage, locations } = await scan({
    'api/bun.lock': JSON.stringify({
      workspaces: { '': { peerDependencies: { '@lib/ui': '^1' } } },
      packages: { '@lib/ui': ['@lib/ui@1.2.3', '', {}] },
    }),
    'web/package-lock.json': JSON.stringify({
      packages: {
        'node_modules/@lib/ui': { version: '1.2.3', dev: true },
        'node_modules/plugin': { version: '1.0.0', peerDependencies: { '@lib/ui': '*' } },
      },
    }),
    'docs/pnpm-lock.yaml': `lockfileVersion: '9.0'
importers:
  examples/minimal:
    devDependencies:
      '@lib/ui':
        version: 1.2.3
snapshots:
  '@lib/ui@1.2.3': {}
  unresolved@1.0.0: {}`,
    'docs/examples/minimal/package.json': '{"peerDependencies":{"@lib/ui":"*"}}',
  })
  assert.equal(coverage.complete, true)
  assert.deepEqual(locations.get('pkg:npm/%40lib/ui@1.2.3'), [
    { kind: 'lockfile', path: 'api/bun.lock', scope: 'runtime', peer: true },
    { kind: 'lockfile', path: 'web/package-lock.json', scope: 'dev', peer: true },
    { kind: 'lockfile', path: 'docs/pnpm-lock.yaml', scope: 'dev', peer: true },
  ])
  assert.equal(locations.get('pkg:npm/unresolved@1.0.0')?.[0]?.scope, null)
})

test('keeps readable versions while reporting excluded formats and local Go replacements', async () => {
  const { coverage, locations } = await scan({
    'cmd/go.mod':
      'module sample\nrequire (\nexample.org/one v1.2.3\nexample.org/two v1.2.0\n)\nreplace example.org/two => ../two',
    'web/yarn.lock': '',
  })
  assert.equal(coverage.complete, false)
  assert.equal(
    coverage.lockfiles.find((lock) => lock.path === 'web/yarn.lock')?.state,
    'unsupported',
  )
  assert.equal(coverage.treeProblem?.includes('cmd/go.mod'), true)
  assert.deepEqual(locations.get('pkg:golang/example.org/one@v1.2.3'), [
    { kind: 'lockfile', path: 'cmd/go.mod', scope: null },
  ])
})

function workspaceFiles(count: number): Record<string, string> {
  const sources: Record<string, string> = {}
  const importers = []
  for (let index = 1; index <= count; index += 1) {
    importers.push(`  packages/${index}:
    dependencies:
      ui:
        version: 1.0.0`)
    sources[`packages/${index}/package.json`] =
      index === count ? '{"peerDependencies":{"ui":"*"}}' : '{}'
  }
  return {
    'pnpm-lock.yaml': `lockfileVersion: '9.0'
importers:
${importers.join('\n')}
snapshots:
  ui@1.0.0: {}`,
    ...sources,
    'api/go.mod': 'module api\nrequire example.org/one v1.2.3',
  }
}

test('reads peer declarations in the last of 42 workspaces when GitHub has quota', async () => {
  const { coverage, locations } = await scan(workspaceFiles(42))
  assert.deepEqual(locations.get('pkg:npm/ui@1.0.0'), [
    { kind: 'lockfile', path: 'pnpm-lock.yaml', scope: 'runtime', peer: true },
  ])
  assert.equal(coverage.complete, true)
  assert.equal(coverage.peerProblem, undefined)
  assert.equal(coverage.lockfiles.length, 2)
})

test('reserves the last GitHub request for a lockfile and reports missing peer labels separately', async () => {
  const { coverage, locations } = await scan(workspaceFiles(1), 3)
  assert.equal(coverage.complete, true)
  assert.equal(coverage.treeProblem, null)
  assert.equal(coverage.peerProblem?.includes('pnpm-lock.yaml'), true)
  assert.deepEqual(locations.get('pkg:npm/ui@1.0.0'), [
    { kind: 'lockfile', path: 'pnpm-lock.yaml', scope: 'runtime' },
  ])
  assert.ok(locations.has('pkg:golang/example.org/one@v1.2.3'))
})

test('a malformed workspace manifest does not hide a real lockfile gap', async () => {
  const { coverage } = await scan({
    ...workspaceFiles(1),
    'packages/1/package.json': '{',
    'web/yarn.lock': '',
  })
  assert.equal(coverage.complete, false)
  assert.equal(coverage.treeProblem, null)
  assert.equal(coverage.peerProblem?.includes('packages/1/package.json'), true)
  assert.ok(coverage.lockfiles.some((lock) => lock.state === 'unsupported'))
})

const malformed = /broken\/package-lock\.json/u
test('a malformed nested lockfile identifies its path instead of reporting a complete scan', async () => {
  await assert.rejects(scan({ 'broken/package-lock.json': '{"packages":[1]}' }), malformed)
})

const missingRepo = /repository not found or inaccessible/iu
const missingBlob = /could not read go\.mod.*404/iu
const unsupportedFile = /yarn\.lock cannot be read/u
const emptyRepo = /empty repository/iu

const requestFailure = async (status: number, found = false) =>
  await githubSbom(
    'sample/project',
    new AbortController().signal,
    () => {},
    async (url) =>
      found && url.includes('trees/')
        ? Response.json({
            truncated: false,
            tree: [{ path: 'go.mod', type: 'blob', size: 15, sha: 'a'.repeat(40) }],
          })
        : new Response(null, { status }),
  )

test('distinguishes a missing or private repository, an empty repository and a missing blob', async () => {
  await assert.rejects(requestFailure(404), missingRepo)
  await assert.rejects(requestFailure(409), emptyRepo)
  await assert.rejects(requestFailure(404, true), missingBlob)
  await assert.rejects(scan({ 'yarn.lock': '# yarn lockfile v1' }), unsupportedFile)
})
