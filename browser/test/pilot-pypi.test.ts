import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { resolveRequirements } from '../pilot/pypi.ts'
import { pythonPackages } from '../pilot/python.ts'

function release(name: string, version: string, dependencies: string[] = []) {
  return { name, version, requires_dist: dependencies, requires_python: '>=3.9', yanked: false }
}

async function resolve(releases: Map<string, unknown>, requirements = 'client==1') {
  const result = pythonPackages('requirements.txt', requirements)
  const requests: string[] = []
  const saved = globalThis.fetch
  try {
    globalThis.fetch = async (input, init) => {
      const url = input instanceof Request ? input.url : String(input)
      requests.push(url)
      assert.equal(init?.credentials, 'omit')
      assert.equal(init.redirect, 'error')
      assert.equal(init.referrerPolicy, 'no-referrer')
      const info = releases.get(new URL(url).pathname)
      return info === undefined ? new Response(null, { status: 404 }) : Response.json({ info })
    }
    await resolveRequirements(result, '3.14', () => {})
    return { result, requests }
  } finally {
    globalThis.fetch = saved
  }
}

test('resolves exact and compatible latest releases, respecting markers, duplicate edges and cycles', async () => {
  const { result, requests } = await resolve(
    new Map([
      [
        '/pypi/client/1/json',
        release('Client', '1', [
          'shared_lib (>=1.9,<2)',
          'core==2.1',
          "cli; extra == 'cli'",
          "old; python_version < '3.14'",
        ]),
      ],
      ['/pypi/shared-lib/json', release('Shared.Lib', '1.10', ['client>=1'])],
      ['/pypi/core/2.1/json', release('core', '2.1', ['shared-lib~=1.10'])],
    ]),
  )
  assert.deepEqual(result.packages, [
    { name: 'client', version: '1' },
    { name: 'shared-lib', version: '1.10' },
    { name: 'core', version: '2.1' },
  ])
  assert.equal(result.skipped, 0)
  assert.ok(result.coverage.includes('PyPI'))
  assert.deepEqual(requests, [
    'https://pypi.org/pypi/client/1/json',
    'https://pypi.org/pypi/shared-lib/json',
    'https://pypi.org/pypi/core/2.1/json',
  ])
})

test('a late conflict discards inferred packages and their descendants, preserving the direct pin', async () => {
  const { result } = await resolve(
    new Map([
      ['/pypi/client/1/json', release('client', '1', ['shared', 'plugin'])],
      ['/pypi/shared/json', release('shared', '2', ['helper'])],
      ['/pypi/plugin/json', release('plugin', '1', ['shared<2'])],
      ['/pypi/helper/json', release('helper', '1')],
    ]),
  )
  assert.deepEqual(result.packages, [{ name: 'client', version: '1' }])
  assert.equal(result.skipped, 1)
  assert.ok(result.coverage.includes('Partial'))
})

test('does not infer an older release when the latest fails a version constraint', async () => {
  const { result, requests } = await resolve(
    new Map([
      ['/pypi/client/1/json', release('client', '1', ['lib>=1,!=2.*'])],
      ['/pypi/lib/json', release('lib', '2.1')],
    ]),
  )
  assert.equal(requests.length, 2)
  assert.equal(result.skipped, 1)
  assert.deepEqual(result.packages, [{ name: 'client', version: '1' }])
})

test.each<[string, Partial<ReturnType<typeof release>>]>([
  ['package name mismatch', { name: 'other' }],
  ['version mismatch', { version: '2' }],
  ['yanked release', { yanked: true }],
  ['incompatible interpreter', { requires_python: '>=3.15' }],
  ['external dependency URL', { requires_dist: ['custom @ https://example.invalid/a.whl'] }],
])('stops PyPI resolution on %s', async (_reason, overrides) => {
  const { result, requests } = await resolve(
    new Map([
      ['/pypi/client/1/json', release('client', '1', ['lib==1'])],
      ['/pypi/lib/1/json', { ...release('lib', '1'), ...overrides }],
    ]),
  )
  assert.equal(requests.length, 2)
  assert.equal(result.skipped, 1)
  assert.deepEqual(result.packages, [{ name: 'client', version: '1' }])
})

test('incomplete requirements cannot safely constrain transitive versions', async () => {
  const { result, requests } = await resolve(new Map(), 'client==1\nshared<2')
  assert.deepEqual(requests, [])
  assert.equal(result.skipped, 1)
  assert.deepEqual(result.packages, [{ name: 'client', version: '1' }])
})
