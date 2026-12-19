import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { externalImports } from '../pilot/runner-imports.ts'

const graph = (...names: string[]) => ({
  outputs: { route: { imports: names.map((path) => ({ external: true, path })) } },
})
const root = { version: '1.0.0', specifier: '^1.0.0' }
const lock = {
  importers: { '.': { dependencies: { db: root, client: root, unused: root } } },
  packages: { 'db@1.0.0': { peerDependencies: { client: '^1.0.0' } } },
  snapshots: {
    'db@1.0.0': { dependencies: { driver: '2.0.0', compiler: '3.0.0', client: '1.0.0' } },
    'driver@2.0.0': {},
    'compiler@3.0.0': {},
    'unused@1.0.0': {},
    'client@1.0.0': {},
  },
}

test('traces server externals through compiled entrypoints and required peers', async () => {
  const candidates = await externalImports(
    lock,
    graph('db/query', 'node:fs'),
    `[
    // The framework externalizes each of these packages when imported.
    "client", "driver", "compiler", "unused",
  ]`,
    async (name, version, paths) => {
      assert.equal(name, 'db')
      assert.equal(version, '1.0.0')
      assert.deepEqual(paths, ['db/query'])
      return graph('driver/connection')
    },
  )
  assert.deepEqual(
    candidates,
    new Map([
      ['client', { ...root, paths: ['client'] }],
      ['driver', { version: '2.0.0', specifier: '2.0.0', paths: ['driver/connection'] }],
    ]),
  )
})

test('preserves multiple entrypoints when a package has no root export', async () => {
  const found = await externalImports(
    lock,
    graph('client/reader', 'client/writer'),
    '["client"]',
    async () => graph(),
  )
  assert.deepEqual(found.get('client')?.paths, ['client/reader', 'client/writer'])
})

test('ignores traversal, undeclared imports and unresolved optional peers', async () => {
  const optional = {
    ...lock,
    packages: {
      'db@1.0.0': {
        peerDependencies: { client: '^1.0.0' },
        peerDependenciesMeta: { client: { optional: true } },
      },
    },
  }
  const imports = await externalImports(
    optional,
    graph('db', 'db/../driver', 'unknown'),
    '["client","driver"]',
    async (_, __, paths) => {
      assert.deepEqual(paths, ['db'])
      return graph()
    },
  )
  assert.equal(imports.size, 0)
})

test('Pages Router considers only imported runtime packages before framework transpilation', async () => {
  const found = await externalImports(
    lock,
    graph('db/query', 'node:fs', 'undeclared', 'client/../driver'),
    undefined,
    async () => graph(),
  )
  assert.deepEqual(found, new Map([['db', { ...root, paths: ['db/query'] }]]))
})
