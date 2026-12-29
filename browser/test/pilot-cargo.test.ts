import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { cargoPackages } from '../pilot/cargo.ts'

const source = 'registry+https://github.com/rust-lang/crates.io-index'
const version = '1.0.0'
const partial = /Partial.*dev/u
const missing = /dependency in Cargo.lock/u

test('follows normal, build and target edges across workspace members, including inherited aliases', () => {
  const lock = {
    version: 4,
    package: [
      { name: 'app', version, dependencies: ['codec 1.0.0', 'codec 2.1.0', 'tests'] },
      { name: 'worker', version, dependencies: ['native', 'codegen'] },
      { name: 'codec', version, source },
      { name: 'codec', version: '2.1.0', source, dependencies: ['shared'] },
      { name: 'native', version, source, dependencies: ['shared'] },
      { name: 'shared', version, source },
      { name: 'tests', version, dependencies: ['test-only'] },
      { name: 'test-only', version, source },
      { name: 'codegen', version, source },
    ],
  }
  const workspace = {
    members: ['crates/*'],
    exclude: ['tests'],
    package: { version },
    dependencies: { format: { package: 'codec', version: '2' } },
  }
  const app = {
    package: { name: 'app', version: { workspace: true } },
    dependencies: { format: { workspace: true } },
    'dev-dependencies': { codec: '1', tests: { path: '../../tests' } },
  }
  const worker = {
    package: { name: 'worker', version },
    target: { 'cfg(unix)': { dependencies: { native: '1' } } },
    'build-dependencies': { codegen: '1' },
  }
  const result = cargoPackages(
    lock,
    new Map<string, unknown>([
      ['Cargo.toml', { workspace }],
      ['crates/app/Cargo.toml', app],
      ['crates/worker/Cargo.toml', worker],
      [
        'tests/Cargo.toml',
        { package: { name: 'tests', version }, dependencies: { 'test-only': '1' } },
      ],
    ]),
  )
  assert.deepEqual(result.packages, [
    { name: 'codec', version: '2.1.0' },
    { name: 'native', version },
    { name: 'codegen', version },
    { name: 'shared', version },
  ])
})

test('separates the versions that build scripts and tests use of the same crate', () => {
  const lock = {
    version: 4,
    package: [
      { name: 'app', version, dependencies: ['gen 1.0.0', 'gen 2.0.0', 'gen 3.0.0', 'mock'] },
      { name: 'gen', version, source },
      { name: 'gen', version: '2.0.0', source, dependencies: ['parser'] },
      { name: 'gen', version: '3.0.0', source },
      { name: 'parser', version, source },
      { name: 'mock', version, source },
    ],
  }
  const packages = (dependencies: Record<string, unknown>) =>
    cargoPackages(
      lock,
      new Map([
        [
          'Cargo.toml',
          {
            package: { name: 'app', version },
            'dev-dependencies': { gen: '1', mock: '1' },
            ...dependencies,
          },
        ],
      ]),
    ).packages.map((pkg) => `${pkg.name}@${pkg.version}`)
  assert.deepEqual(packages({ 'build-dependencies': { gen: '2' } }), ['gen@2.0.0', 'parser@1.0.0'])
  // Two shipped declarations are ambiguous, so every locked version stays.
  assert.deepEqual(
    packages({
      dependencies: { gen: '3' },
      target: { 'cfg(unix)': { build_dependencies: { gen: '2' } } },
    }),
    ['gen@1.0.0', 'gen@2.0.0', 'gen@3.0.0', 'parser@1.0.0'],
  )
})

test('keeps public dependencies below paths, Git and other registries without misidentifying their parents', () => {
  const external = 'git+https://example.org/fork#abc'
  const lock = {
    version: 3,
    package: [
      { name: 'app', version, dependencies: ['helper 1.0.0', `helper 1.0.0 (${external})`] },
      { name: 'helper', version, dependencies: ['private'] },
      { name: 'helper', version, source: external, dependencies: ['other'] },
      { name: 'helper', version, source },
      {
        name: 'private',
        version,
        source: 'registry+https://example.org/index',
        dependencies: ['public'],
      },
      { name: 'other', version, source },
      { name: 'public', version, source },
    ],
  }
  const root = {
    package: { name: 'app', version },
    dependencies: {
      helper: { path: 'local' },
      fork: { package: 'helper', git: 'https://example.org/fork' },
    },
  }
  const result = cargoPackages(lock, new Map([['Cargo.toml', root]]))
  assert.deepEqual(result.packages, [
    { name: 'other', version },
    { name: 'public', version },
  ])
  assert.equal(result.skipped, 2)
})

test('labels lock-only inventory and rejects broken references rather than losing whole branches', () => {
  const lock = {
    version: 4,
    package: [
      { name: 'app', version, dependencies: ['release'] },
      { name: 'release', version, source },
    ],
  }
  const result = cargoPackages(lock, new Map())
  assert.deepEqual(result.packages, [{ name: 'release', version }])
  assert.match(result.coverage, partial)
  lock.package.pop()
  assert.throws(() => cargoPackages(lock, new Map()), missing)
})
