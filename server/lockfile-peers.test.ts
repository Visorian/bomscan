import { expect, it } from 'vitest'

import { bunPeers } from './bun-lock.ts'
import { npmPeers } from './npm-lock.ts'
import { pnpmPeers, pnpmWorkspaces } from './pnpm-lock.ts'

it('resolves Bun workspace and package peers at the nearest installed version', () => {
  const lock = `{
    "workspaces": {
      "": { "name": "app", "peerDependencies": { "@ui/theme": "*" } },
    },
    "packages": {
      "@ui/theme": ["@ui/theme@1.2.0", "", {}],
      "host": ["host@1.0.0", "", {}],
      "plugin": ["plugin@1.0.0", "", {
        "peerDependencies": { "host": "^2", "missing": "*" },
        "optionalPeers": ["host", "missing"]
      }],
      "plugin/host": ["host@2.1.0", "", {}],
    },
  }`
  expect(bunPeers(lock)).toStrictEqual(new Set(['@ui/theme@1.2.0', 'host@2.1.0']))
})

it('joins pnpm v9 peer declarations to the resolved dependencies of each snapshot', () => {
  const lock = `lockfileVersion: '9.0'
packages:
  plugin@1.0.0:
    peerDependencies:
      '@ui/theme': '*'
      missing: '*'
  '@ui/theme@1.2.0': {}
  '@ui/theme@2.0.0': {}
  helper@1.0.0: {}
snapshots:
  plugin@1.0.0(@ui/theme@1.2.0):
    dependencies:
      '@ui/theme': 1.2.0
      helper: 1.0.0
  plugin@1.0.0(@ui/theme@2.0.0):
    dependencies:
      '@ui/theme': 2.0.0
  '@ui/theme@1.2.0': {}
  '@ui/theme@2.0.0': {}
  helper@1.0.0: {}`
  expect(pnpmPeers(lock)).toStrictEqual(new Set(['@ui/theme@1.2.0', '@ui/theme@2.0.0']))
})

it('skips the lines of a multi-line deprecation message in a pnpm lockfile', () => {
  const lock = `lockfileVersion: '9.0'
packages:
  plugin@1.0.0:
    deprecated: |-
      No longer supported.

      Use this: other
    peerDependencies:
      host: '*'
  host@1.2.0: {}
snapshots:
  plugin@1.0.0(host@1.2.0):
    dependencies:
      host: 1.2.0
  host@1.2.0: {}`
  expect(pnpmPeers(lock)).toStrictEqual(new Set(['host@1.2.0']))
})

it('reads pnpm v6 peers from the qualified packages entry', () => {
  const lock = `lockfileVersion: '6.0'
packages:
  /plugin@1.0.0(host@1.2.0):
    peerDependencies:
      host: ^1
    dependencies:
      host: 1.2.0
  /host@1.2.0: {}`
  expect(pnpmPeers(lock)).toStrictEqual(new Set(['host@1.2.0']))
})

it('matches a pnpm workspace peer only to its own installed version', () => {
  const content = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react:
        version: 18.3.1
  packages/plugin:
    devDependencies:
      react:
        version: 19.2.0
  packages/empty: {}
snapshots:
  react@18.3.1: {}
  react@19.2.0: {}`
  const manifests = new Map([
    ['.', '{}'],
    ['packages/plugin', '{"peerDependencies":{"react":"*","uninstalled":"*"}}'],
  ])
  expect(pnpmWorkspaces(content)).toStrictEqual(['.', 'packages/plugin'])
  expect(pnpmPeers(content, manifests)).toStrictEqual(new Set(['react@19.2.0']))
})

it('combines npm peer flags and declarations, including peers also installed for development', () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { peerDependencies: { '@ui/theme': '^1' } },
      'node_modules/@ui/theme': { dev: true, version: '1.2.0' },
      'node_modules/host': { version: '1.0.0' },
      'node_modules/other': { peer: true, version: '3.0.0' },
      'node_modules/suite/node_modules/host': { version: '2.1.0' },
      'node_modules/suite/node_modules/plugin': {
        peerDependencies: { host: '^2', missing: '*' },
        version: '1.0.0',
      },
    },
  })
  expect(npmPeers(lock)).toStrictEqual(new Set(['@ui/theme@1.2.0', 'host@2.1.0', 'other@3.0.0']))
})
