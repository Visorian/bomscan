import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { npmInstall, npmProduction } from '../pilot/npm-install.ts'

function lock(packages: Record<string, unknown>, lockfileVersion = 3) {
  const contents = JSON.stringify({ lockfileVersion, packages })
  return new Map([['package-lock.json', new TextEncoder().encode(contents)]])
}

const sha512 = btoa('a'.repeat(64))
const pkg = { version: '1.2.3', integrity: `sha512-${sha512}` }

test('pins v2 packages and resolves nested scoped commands from their own .bin directory', () => {
  const packages = {
    '': { name: 'project', version: '0.0.0' },
    'node_modules/@one/parent/node_modules/@two/child': { ...pkg, bin: './src/cmd.js' },
    'node_modules/@one/parent': { ...pkg, bin: { run: 'cli.js' } },
  }
  const plan = npmInstall(lock(packages, 2))
  assert.deepEqual(plan[0]?.bins, [
    { path: 'node_modules/.bin/run', target: '../@one/parent/cli.js' },
  ])
  assert.deepEqual(plan[1], {
    path: 'node_modules/@one/parent/node_modules/@two/child',
    pin: {
      version: '1.2.3',
      url: 'https://registry.npmjs.org/@two/child/-/child-1.2.3.tgz',
      sha512,
    },
    bins: [
      {
        path: 'node_modules/@one/parent/node_modules/.bin/child',
        target: '../@two/child/src/cmd.js',
      },
    ],
  })
})

test('filters v3 platform constraints and nested dependencies of incompatible parents', () => {
  const plan = npmInstall(
    lock({
      'node_modules/ok': { ...pkg, os: ['linux', '!darwin'], cpu: 'arm64', libc: ['musl'] },
      'node_modules/portable': { ...pkg, os: 'any', cpu: ['!x64'], libc: '!glibc' },
      'node_modules/mac': { ...pkg, os: ['darwin'] },
      'node_modules/mac/node_modules/helper': pkg,
      'node_modules/intel': { ...pkg, cpu: ['x64', '!arm64'] },
      'node_modules/glibc': { ...pkg, libc: 'glibc' },
      'node_modules/excluded': { ...pkg, os: ['linux', '!linux'] },
    }),
  )
  assert.deepEqual(
    plan.map(({ path }) => path),
    ['node_modules/ok', 'node_modules/portable'],
  )
})

test('assigns colliding commands once in stable package path order', () => {
  const plan = npmInstall(
    lock({
      'node_modules/tool': { ...pkg, bin: { tool: 'index.js' } },
      'node_modules/@app/tool': { ...pkg, bin: { tool: 'bin/tool' } },
    }),
  )
  assert.deepEqual(
    plan.flatMap(({ bins }) => bins),
    [{ path: 'node_modules/.bin/tool', target: '../@app/tool/bin/tool' }],
  )
})

test('lists each production package once without development tools', () => {
  const project = lock({
    '': { name: 'project', dependencies: { app: '^1' }, devDependencies: { tool: '^1' } },
    'node_modules/mac': { ...pkg, os: ['darwin'] },
    'node_modules/mac/node_modules/shared': pkg,
    'node_modules/app': { ...pkg, bundleDependencies: ['inner'] },
    'node_modules/app/node_modules/inner': { version: '2.0.0', inBundle: true },
    'node_modules/app/node_modules/shared': pkg,
    'node_modules/shared': { ...pkg, version: '3.0.0' },
    'node_modules/tool': { ...pkg, dev: true },
    'node_modules/tool/node_modules/shared': pkg,
    // npm marks a development tool that an optional dependency also needs like this.
    'node_modules/both': { ...pkg, devOptional: true },
    'node_modules/peer': { ...pkg, peer: true },
  })
  assert.deepEqual(
    npmProduction(project, (path) => !path.startsWith('node_modules/mac')),
    [
      'node_modules/app',
      'node_modules/app/node_modules/inner',
      'node_modules/app/node_modules/shared',
      'node_modules/shared',
      'node_modules/both',
      'node_modules/peer',
    ],
  )
})

const invalidPackagePath = /Invalid npm package path/u
const invalidBin = /Invalid npm bin/u
const invalidVersion = /v2 or v3/u
const unsupportedWorkspace = /workspaces/u
const unsupportedPackage = /linked|Invalid npm|registry|SHA-512/u

test('rejects unsafe package and executable locations', () => {
  for (const path of [
    '../node_modules/foo',
    '/node_modules/a',
    'node_modules/../node_modules/bar',
    'node_modules/@org/../tool',
    'node_modules/p/lib/node_modules/other',
    String.raw`node_modules/a\b`,
    'node_modules/.bin/cmd',
    'node_modules/--help',
  ]) {
    assert.throws(() => npmInstall(lock({ [path]: pkg })), invalidPackagePath)
  }
  for (const bin of [
    { '../run': 'bin/tool' },
    { '--flag': 'a' },
    '/etc/passwd',
    'bin/../tool',
    'bin//tool',
    String.raw`a\b`,
    'cli;echo',
  ]) {
    assert.throws(() => npmInstall(lock({ 'node_modules/pkg': { ...pkg, bin } })), invalidBin)
  }
})

test('rejects workspaces, links, nonregistry sources and missing or malformed SHA-512', () => {
  assert.throws(() => npmInstall(lock({}, 1)), invalidVersion)
  assert.throws(() => npmInstall(lock({ '': { workspaces: ['apps/*'] } })), unsupportedWorkspace)
  for (const entry of [
    { link: true, resolved: '../local' },
    { ...pkg, version: 'file:../../directory' },
    { ...pkg, version: 'workspace:*' },
    { ...pkg, name: '../other' },
    { ...pkg, resolved: 'https://example.test/lib.tgz' },
    { ...pkg, resolved: 'git+ssh://example.test/org/lib' },
    { version: '1.2.3' },
    { ...pkg, integrity: 'sha512-incomplete' },
    { ...pkg, integrity: 'sha1-untrusted' },
  ]) {
    assert.throws(() => npmInstall(lock({ 'node_modules/lib': entry })), unsupportedPackage)
  }
})

test('uses the pinned parent archive for declared bundled packages and links their commands', () => {
  const plan = npmInstall(
    lock({
      'node_modules/wrapper': { ...pkg, bundleDependencies: ['@cli/tool'] },
      'node_modules/wrapper/node_modules/@cli/tool': {
        inBundle: true,
        version: '2.0.0',
        bin: 'bin/run',
      },
      'node_modules/wrapper/node_modules/extra': pkg,
    }),
  )
  assert.deepEqual(
    plan.map(({ path }) => path),
    ['node_modules/wrapper', 'node_modules/wrapper/node_modules/extra'],
  )
  assert.deepEqual(plan[0]?.bins, [
    { path: 'node_modules/wrapper/node_modules/.bin/tool', target: '../@cli/tool/bin/run' },
  ])
})

const invalidBundle = /bundled package/u
test('rejects bundle claims outside an installed parent or with a separate source', () => {
  const child = { version: '1.0.0', inBundle: true }
  const parent = { ...pkg, bundleDependencies: ['tool'] }
  const nested = 'node_modules/wrapper/node_modules/tool'
  for (const packages of [
    { 'node_modules/tool': child },
    { [nested]: child },
    { 'node_modules/wrapper': { ...pkg, bundleDependencies: ['other'] }, [nested]: child },
    { 'node_modules/wrapper': parent, [nested]: { ...child, resolved: 'file:../../other' } },
  ]) {
    assert.throws(() => npmInstall(lock(packages)), invalidBundle)
  }
  assert.throws(
    () => npmInstall(lock({ 'node_modules/wrapper': parent, [nested]: { version: '1.0.0' } })),
    unsupportedPackage,
  )
})
