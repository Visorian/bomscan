import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { fields, parse } from '../../shared/json.ts'
import { traceRegistry, traceWorkspace, tracedManifests } from '../pilot/runner-next.ts'

const badDigest = /Integrity check failed/u
const integrity = `sha512-${'A'.repeat(86)}==`
const pkg = { resolution: { integrity } }
const dependencies = { next: { specifier: '^16.0.0', version: '16.1.0(react@19.0.0)' } }
const lock = {
  lockfileVersion: '9.0',
  importers: { '.': { dependencies: { ...dependencies, unrelated: { version: '1.0.0' } } } },
  packages: {
    'next@16.1.0': pkg,
    'react@19.0.0': pkg,
    'unrelated@1.0.0': pkg,
    'binary@2.0.0': { ...pkg, cpu: ['arm64'] },
  },
  snapshots: {
    'next@16.1.0(react@19.0.0)': {
      dependencies: { react: '19.0.0' },
      optionalDependencies: { binary: '2.0.0' },
    },
    'react@19.0.0': {},
    'unrelated@1.0.0': {},
    'binary@2.0.0': {},
  },
}

test('retains the locked peer context for Next without staging unrelated or incompatible packages', () => {
  const projection = traceWorkspace(lock, '^16.0.0')
  const projected = fields(parse(projection.lock))
  assert.deepEqual(projected.get('importers'), { '.': { dependencies } })
  assert.deepEqual(
    [...fields(projected.get('snapshots')).keys()],
    ['next@16.1.0(react@19.0.0)', 'react@19.0.0', 'binary@2.0.0'],
  )
  assert.deepEqual(
    projection.pins.map((pin) => pin.url),
    [
      'https://registry.npmjs.org/next/-/next-16.1.0.tgz',
      'https://registry.npmjs.org/react/-/react-19.0.0.tgz',
    ],
  )
  assert.equal(Object.keys(lock.packages).length, 4)
})

test('rejects stale inputs, missing peer snapshots and downloads outside the npm registry', () => {
  assert.throws(() => traceWorkspace(lock, '^15.0.0'))
  assert.throws(() => traceWorkspace({ ...lock, snapshots: {} }, '^16.0.0'))
  const external = { resolution: { integrity, tarball: 'https://example.invalid/next.tgz' } }
  assert.throws(() =>
    traceWorkspace({ ...lock, packages: { ...lock.packages, 'next@16.1.0': external } }, '^16.0.0'),
  )
  assert.throws(() => traceWorkspace({ ...lock, patchedDependencies: {} }, '^16.0.0'))
})

test('accepts only real package manifest paths below the traced store and project root', () => {
  const manifestContent = '{"name":"example","version":"1.0.0"}\n'
  const path = 'node_modules/.pnpm/example@1.0.0/node_modules/example/package.json'
  const encode = (name: string) =>
    JSON.stringify({ 'package.json': btoa('{}'), [name]: btoa(manifestContent) })
  assert.deepEqual(
    tracedManifests(encode(path)).get(path),
    new TextEncoder().encode(manifestContent),
  )
  const server = encode('.next/package.json')
  assert.deepEqual(
    tracedManifests(server, JSON.stringify({ [path]: btoa(manifestContent) })).get(path),
    new TextEncoder().encode(manifestContent),
  )
  assert.throws(() => tracedManifests(server, JSON.stringify({ 'package.json': btoa('{}') })))
  for (const invalid of [
    '../package.json',
    '/etc/package.json',
    'node_modules/.pnpm/../../package.json',
    'node_modules/.pnpm/example/scripts/preinstall.js',
    'node_modules/.pnpm/foo\n/package.json',
  ]) {
    assert.throws(() => tracedManifests(encode(invalid)))
  }
})

test('requires a verified retry for a failed optional trace package but skips unused pins', async () => {
  const original = globalThis.fetch
  const path = '/a/-/a-1.0.0.tgz'
  const url = `https://registry.npmjs.org${path}`
  const pin = {
    url,
    version: '1.0.0',
    sha512: createHash('sha512').update('verified').digest('base64'),
  }
  const registry = traceRegistry(
    [pin, { ...pin, url: 'https://registry.npmjs.org/b/-/b-1.0.0.tgz' }],
    () => {},
    new AbortController().signal,
  )
  const request = new Request(`http://npm.invalid${path}`)
  const responses = ['changed', 'verified']
  globalThis.fetch = async (target) => {
    assert.equal(target, url)
    return new Response(responses.shift())
  }
  try {
    assert.equal((await registry.serve(request)).status, 503)
    assert.throws(registry.verify, badDigest)
    assert.equal(await (await registry.serve(request)).text(), 'verified')
    registry.verify()
  } finally {
    globalThis.fetch = original
  }
})

test('skips the native compiler and keeps external runtime imports for server traces', () => {
  const name = '@next/swc-linux-arm64-musl'
  const snapshot = 'next@16.1.0(react@19.0.0)'
  const input = {
    ...lock,
    packages: { ...lock.packages, [`${name}@16.1.0`]: { ...pkg, cpu: ['arm64'] } },
    snapshots: {
      ...lock.snapshots,
      [snapshot]: { ...lock.snapshots[snapshot], optionalDependencies: { [name]: '16.1.0' } },
      [`${name}@16.1.0`]: {},
    },
  }
  const projection = traceWorkspace(
    input,
    '^16.0.0',
    new Map([['unrelated', { specifier: '1.0.0', version: '1.0.0' }]]),
  )
  assert.ok(!fields(fields(parse(projection.lock)).get('snapshots')).has(`${name}@16.1.0`))
  assert.deepEqual(fields(parse(projection.manifest)).get('dependencies'), {
    next: '^16.0.0',
    unrelated: '1.0.0',
  })
})

test('keeps target optionals while omitting unrequested tool peers from the isolated server install', () => {
  const snapshot = 'next@16.1.0(react@19.0.0)'
  const input = {
    ...lock,
    packages: {
      ...lock.packages,
      'next@16.1.0': { ...pkg, peerDependenciesMeta: { tool: { optional: true } } },
      'tool@1.2.0': pkg,
      'native@1.1.0': { ...pkg, cpu: ['x64'], libc: ['musl'] },
    },
    snapshots: {
      ...lock.snapshots,
      [snapshot]: {
        ...lock.snapshots[snapshot],
        optionalDependencies: { tool: '1.2.0', native: '1.1.0' },
      },
      'tool@1.2.0': {},
      'native@1.1.0': {},
    },
  }
  const projection = traceWorkspace(input, '^16.0.0')
  const ids = fields(fields(parse(projection.lock)).get('snapshots'))
  assert.ok(ids.has(snapshot))
  assert.ok(ids.has('native@1.1.0'))
  assert.ok(!ids.has('tool@1.2.0'))
  const staged = traceWorkspace(
    input,
    '^16.0.0',
    new Map([['tool', { specifier: '1.2.0', version: '1.2.0' }]]),
  )
  assert.ok(fields(fields(parse(staged.lock)).get('snapshots')).has('tool@1.2.0'))
})

test('Webpack traces keep optional runtime peers and skip unused Next.js compilers', () => {
  const snapshot = 'next@16.1.0(react@19.0.0)'
  const swc = '@next/swc-linux-x64-musl'
  const pages = {
    ...lock,
    packages: {
      ...lock.packages,
      [`${swc}@16.1.0`]: pkg,
      'unrelated@1.0.0': { ...pkg, peerDependenciesMeta: { peer: { optional: true } } },
      'peer@1.2.0': pkg,
    },
    snapshots: {
      ...lock.snapshots,
      [snapshot]: { ...lock.snapshots[snapshot], optionalDependencies: { [swc]: '16.1.0' } },
      [`${swc}@16.1.0`]: {},
      'unrelated@1.0.0': { optionalDependencies: { peer: '1.2.0' } },
      'peer@1.2.0': {},
    },
  }
  const imports = new Map([['unrelated', { specifier: '1.0.0', version: '1.0.0' }]])
  const projected = traceWorkspace(pages, '^16.0.0', imports, true)
  const snapshots = fields(fields(parse(projected.lock)).get('snapshots'))
  assert.ok(snapshots.has('peer@1.2.0'))
  assert.ok(!snapshots.has(`${swc}@16.1.0`))
})

test('keeps bounded executable bytes only for a package present in the trace', () => {
  const dir = 'node_modules/.pnpm/client@1.2.0/node_modules/client'
  const asset = `${dir}/util/helper.exe`
  const files = { 'package.json': btoa('{}'), [`${dir}/package.json`]: btoa('{"name":"client"}') }
  const bytes = 'MZ\u0000\u0001'
  const accepted = tracedManifests(JSON.stringify({ ...files, [asset]: btoa(bytes) }))
  assert.deepEqual(accepted.get(asset), new TextEncoder().encode(bytes))
  assert.throws(() => tracedManifests(JSON.stringify({ ...files, [asset]: btoa('text') })))
  assert.throws(() =>
    tracedManifests(JSON.stringify({ ...files, [asset]: btoa(bytes + 'x'.repeat(1024 ** 2)) })),
  )
  assert.throws(() =>
    tracedManifests(JSON.stringify({ 'package.json': btoa('{}'), [asset]: btoa(bytes) })),
  )
})
