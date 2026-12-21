import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { lockedPackages, resolvePackage } from '../pilot/javascript-npm.ts'

const hash = `${'a'.repeat(86)}==`
const lock = lockedPackages(
  new Map([
    [
      'pnpm-lock.yaml',
      new TextEncoder().encode(`lockfileVersion: '9.0'
overrides:
  tool: ~1.2.0
importers:
  .:
    dependencies:
      '@demo/lib':
        specifier: catalog:prod
        version: 1.0.0
      tool:
        specifier: ~1.2.0
        version: 1.2.1
  packages/ui:
    devDependencies:
      '@demo/lib':
        specifier: 'catalog:'
        version: 2.0.0(react@19.0.0)
packages:
  fixture@file:test/deps/fixture:
    resolution: {directory: test/deps/fixture, type: directory}
  '@demo/lib@1.0.0':
    resolution: {integrity: sha512-${hash}}
  '@demo/lib@2.0.0':
    resolution: {integrity: sha512-${'b'.repeat(86)}==}
  tool@1.2.1:
    resolution: {integrity: sha512-${hash}}
snapshots:
  fixture@file:test/deps/fixture: {}
  '@demo/lib@1.0.0': {}
  '@demo/lib@2.0.0(react@19.0.0)': {}
  tool@1.2.1: {}
`),
    ],
  ]),
)

test('resolves named and default catalogs from the importing workspace and its overrides', async () => {
  const prod = await resolvePackage(lock, '@demo/lib', 'catalog:prod')
  assert.equal(prod.version, '1.0.0')
  assert.equal(prod.sha512, hash)
  const ui = await resolvePackage(lock, '@demo/lib', 'catalog:', 'packages/ui')
  assert.equal(ui.version, '2.0.0')
  assert.equal((await resolvePackage(lock, 'tool', 'catalog:prod')).version, '1.2.1')
})

const unresolved = /Cannot resolve/u

test('never substitutes an unrelated release or a registry lookup for a missing catalog pin', async () => {
  await assert.rejects(resolvePackage(lock, '@demo/lib', 'catalog:dev'), unresolved)
  const original = globalThis.fetch
  globalThis.fetch = () => assert.fail('Unexpected registry request')
  try {
    await assert.rejects(resolvePackage(lock, 'missing', 'catalog:'), unresolved)
  } finally {
    globalThis.fetch = original
  }
})
