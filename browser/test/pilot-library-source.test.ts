import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { librarySource, lockedLibrary, sourceFirst } from '../pilot/library-source.ts'

const encoder = new TextEncoder()

function library(scripts: Record<string, string>, extra: Record<string, string> = {}) {
  const manifest = { name: 'demo', exports: './dist/index.mjs', scripts }
  const contents = { 'package.json': JSON.stringify(manifest), 'src/index.ts': '', ...extra }
  return new Map(Object.entries(contents).map(([path, text]) => [path, encoder.encode(text)]))
}

test.each([['automd && unbuild'], ['rimraf dist && ts-scripts build']])(
  'bundles the source of a library built with %s',
  (build) => {
    assert.deepEqual(librarySource(library({ build }), 'auto', false), ['src/index.ts'])
  },
)

// From pmndrs/zustand at 599b8d2, with two of its Rollup calls.
const chained = {
  prebuild: 'shx rm -rf dist',
  build: 'pnpm run prebuild && pnpm run "/^build:.*/" && pnpm run postbuild',
  'build:base': 'rollup -c',
  'build:vanilla': 'rollup -c --config-vanilla',
  postbuild:
    'pnpm run patch-d-ts && pnpm run copy && pnpm run patch-old-ts && pnpm run patch-esm-ts',
  'patch-d-ts': String.raw`node --input-type=module -e "import { entries } from './rollup.config.mjs'; import shelljs from 'shelljs'; const { find, sed } = shelljs; find('dist/**/*.d.ts').forEach(f => { entries.forEach(({ find, replacement }) => { sed('-i', new RegExp(' from \'' + find.source.slice(0, -1) + '\';$'), ' from \'' + replacement + '\';', f); }); sed('-i', / from '(\.[^']+)\.ts';$/, ' from \'\$1\';', f); });"`,
  copy: 'shx cp -r dist/src/* dist/esm && shx cp -r dist/src/* dist && shx rm -rf dist/src && shx rm -rf dist/{src,tests} && shx cp package.json README.md LICENSE dist && json -I -f dist/package.json -e "this.private=false; this.devDependencies=undefined; this.optionalDependencies=undefined; this.scripts=undefined; this.prettier=undefined;"',
  'patch-old-ts': 'shx touch dist/ts_version_4.5_and_above_is_required.d.ts',
  'patch-esm-ts': String.raw`node -e "require('shelljs').find('dist/esm/**/*.d.ts').forEach(f=>{var f2=f.replace(/\.ts$/,'.mts');require('fs').renameSync(f,f2);require('shelljs').sed('-i',/ from '(\.[^']+)';$/,' from \'\$1.mjs\';',f2);require('shelljs').sed('-i',/^declare module '(\.[^']+)'/,'declare module \'\$1.mjs\'',f2)})"`,
}

test('follows package scripts that compile, edit declarations and package the output', () => {
  assert.deepEqual(librarySource(library(chained), 'auto', false), ['src/index.ts'])
})

const loop = "require('shelljs').find('dist/**/*.d.ts').forEach"
test.each<[string, Record<string, string>]>([
  ['a project program', { build: 'tsc && node scripts/assets.mjs' }],
  ['a pre script', { prebuild: 'node generate.mjs', build: 'tsc' }],
  ['a post script', { build: 'tsc', postbuild: 'node pack.mjs' }],
  ['a selected script', { ...chained, 'build:wasm': 'wasm-pack build' }],
  ['a missing script', { build: 'tsc && npm run package' }],
  ['a second shell command', { build: 'tsc; node generate.mjs' }],
  ['no compiler', { build: 'automd' }],
  ['a server that starts the output', { build: 'tsc', start: 'node dist/index.mjs' }],
  ['removed source', { build: 'rm -rf src && tsc' }],
  ['removed source outside dist', { build: 'rm -rf dist/../src && tsc' }],
  ['packaging before the compiler', { build: 'cp package.json dist && tsc' }],
  ['copied vendor code', { build: 'tsc && cp vendor/bundle.js dist/' }],
  ['output copied elsewhere', { build: 'tsc && cp dist/index.js server' }],
  ['inline project code', { build: `tsc && node -e "require('./make-server.cjs')"` }],
  ['inline output code', { build: `tsc && node -e "${loop.replace('.d.ts', '.js')}(f=>{})"` }],
  [
    'project code in a declaration loop',
    { build: `tsc && node -e "${loop}(f=>{require('./make-server.cjs')})"` },
  ],
  [
    'file writes in a declaration loop',
    { build: `tsc && node -e "${loop}(f=>{require('fs').writeFileSync('dist/index.js',f)})"` },
  ],
  [
    'dependencies added to the package',
    { build: `tsc && json -I -f dist/package.json -e "this.dependencies={a:'1'}"` },
  ],
])('runs the build script for %s', (_, scripts) => {
  assert.deepEqual(librarySource(library(scripts), 'auto', false), [])
})

test('stops following scripts that call too many others', () => {
  const steps = Array.from({ length: 20_000 }, (_, i) => i)
  const chain = Object.fromEntries(steps.map((i) => [`s${i}`, `npm run s${i + 1}`]))
  const doubled = Object.fromEntries(
    steps.slice(0, 40).map((i) => [`s${i}`, `npm run s${i + 1} && npm run s${i + 1}`]),
  )
  for (const scripts of [
    { ...chain, build: 'npm run s0', s20000: 'tsc' },
    { ...doubled, build: 'npm run s0', s40: 'tsc' },
    { build: 'tsc && npm run build' },
    { build: 'tsc&&'.repeat(200_000) },
  ]) {
    assert.deepEqual(librarySource(library(scripts), 'auto', false), [])
  }
})

test('runs the build script when requested or when a Dockerfile or Go build needs its files', () => {
  const project = library({ build: 'tsc' })
  assert.deepEqual(librarySource(project, 'run', false), [])
  assert.deepEqual(librarySource(project, 'auto', true), [])
})

test('runs the build script without a source entry of the library itself', () => {
  const build = { build: 'tsc' }
  const project = library(build)
  project.delete('src/index.ts')
  assert.deepEqual(librarySource(project, 'auto', false), [])
  project.set('dist/index.mjs', new Uint8Array())
  assert.deepEqual(librarySource(project, 'auto', false), [])
  project.delete('dist/index.mjs')
  project.set('packages/one/package.json', encoder.encode('{"name":"one"}'))
  project.set('packages/one/src/index.ts', new Uint8Array())
  assert.deepEqual(librarySource(project, 'auto', false), [])
  const application = library(build)
  application.set('package.json', encoder.encode(JSON.stringify({ scripts: build })))
  assert.deepEqual(librarySource(application, 'auto', false), [])
})

test('skips a committed CommonJS entry that loads missing build output', () => {
  const manifest = {
    main: './lib/index.cjs',
    exports: {
      node: { import: './dist/index.mjs', require: './lib/index.cjs' },
      default: './dist/browser.mjs',
    },
    scripts: { build: 'unbuild' },
  }
  const project = library(manifest.scripts, {
    'package.json': JSON.stringify(manifest),
    'lib/index.cjs': 'const lib = require("../dist/index.cjs");\nmodule.exports = lib.demo;\n',
    'src/browser.ts': '',
  })
  assert.deepEqual(librarySource(project, 'auto', false), ['src/index.ts'])
  project.set('lib/index.cjs', encoder.encode('module.exports = require("./tool.cjs")'))
  assert.deepEqual(librarySource(project, 'auto', false), ['lib/index.cjs'])
})

const integrity = `sha512-${'a'.repeat(86)}==`
const lock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      server:
        version: 1.0.0(runner@2.0.0)
      shared:
        version: link:shared
    devDependencies:
      runner:
        version: 2.0.0
      compiler:
        version: 3.0.0
  shared:
    dependencies:
      router:
        version: 4.0.0
      host:
        version: link:../host
  host:
    dependencies:
      compiler:
        version: 3.0.0
packages:
  server@1.0.0:
    resolution: {integrity: ${integrity}}
    peerDependencies:
      runner: '*'
    peerDependenciesMeta:
      runner:
        optional: true
  runner@2.0.0:
    resolution: {integrity: ${integrity}}
  compiler@3.0.0:
    resolution: {integrity: ${integrity}}
  router@4.0.0:
    resolution: {integrity: ${integrity}}
  addon-arm64-musl@5.0.0:
    resolution: {integrity: ${integrity}}
    cpu: [arm64]
    libc: [musl]
  addon-x64-gnu@5.0.0:
    resolution: {integrity: ${integrity}}
    cpu: [x64]
    libc: [glibc]
snapshots:
  server@1.0.0(runner@2.0.0):
    optionalDependencies:
      addon-arm64-musl: 5.0.0
      addon-x64-gnu: 5.0.0
      runner: 2.0.0
  runner@2.0.0: {}
  compiler@3.0.0: {}
  router@4.0.0: {}
  addon-arm64-musl@5.0.0: {}
  addon-x64-gnu@5.0.0: {}
`
const generated = {
  name: 'demo',
  packageManager: 'pnpm@11.2.3',
  exports: './dist/index.mjs',
  scripts: {
    build: 'pnpm generate && obuild',
    generate: 'obuild --stub && node ./scripts/generate.ts',
  },
}

function pnpmLibrary(manifest: Record<string, unknown> = {}, extra: Record<string, string> = {}) {
  return library(
    {},
    {
      'package.json': JSON.stringify({ ...generated, ...manifest }),
      'pnpm-lock.yaml': lock,
      'shared/package.json': '{"name":"shared","peerDependencies":{"host":"workspace:*"}}',
      'host/package.json': '{"name":"host"}',
      ...extra,
    },
  )
}

test('resolves a pnpm library whose build runs project code without its script', () => {
  const project = pnpmLibrary()
  assert.deepEqual(librarySource(project, 'auto', false), [])
  for (const mode of ['auto', undefined] as const) {
    const found = lockedLibrary(project, mode, false, assert.fail)
    assert.deepEqual(found?.entries, ['src/index.ts'])
    // Without the dev-only peer, the peer workspace or the addon for another platform.
    assert.deepEqual([...found.pins.keys()].toSorted(), [
      'addon-arm64-musl@5.0.0',
      'router@4.0.0',
      'server@1.0.0',
    ])
  }
})

test('runs the script if a reached importer omits a runtime dependency', () => {
  for (const project of [
    pnpmLibrary({ dependencies: { server: '1', missing: '2' } }),
    pnpmLibrary({ optionalDependencies: { compiler: '3' } }),
    pnpmLibrary({}, { 'shared/package.json': '{"dependencies":{"missing":"2"}}' }),
    pnpmLibrary(
      {},
      {
        'pnpm-lock.yaml': lock.replace('link:shared', 'link:host'),
        'host/package.json': '{"optionalDependencies":{"missing":"2"}}',
      },
    ),
  ]) {
    const messages: string[] = []
    const result = lockedLibrary(project, 'auto', false, (message) => {
      messages.push(message)
    })
    assert.equal(result, undefined)
    assert.ok(messages.join('').includes('Missing pnpm runtime dependency'))
  }
})

test('applies peer exclusions to the importer that declares them, not registry snapshots', () => {
  const linked = lock.replace(
    '    optionalDependencies:',
    '    dependencies:\n      host: link:host\n    optionalDependencies:',
  )
  const project = pnpmLibrary({ peerDependencies: { host: '*' } }, { 'pnpm-lock.yaml': linked })
  const result = lockedLibrary(project, 'auto', false, assert.fail)
  assert.ok(result)
  assert.ok(result.pins.has('compiler@3.0.0'))
})

const prelude = `lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      hooks:
        version: 1.0.0
---
`
test.each<[string, ReturnType<typeof pnpmLibrary>]>([
  ['a private package', pnpmLibrary({ private: true })],
  ['a start script', pnpmLibrary({ scripts: { ...generated.scripts, start: 'node dist' } })],
  ['no library entry', pnpmLibrary({ exports: undefined, bin: './dist/cli.mjs' })],
  ['no source entry', pnpmLibrary({ exports: './dist/index.mjs' }, { 'dist/index.mjs': '' })],
  ['no exact pnpm version', pnpmLibrary({ packageManager: 'pnpm@11' })],
  ['an npm lockfile', pnpmLibrary({}, { 'package-lock.json': '{}' })],
  ['an older lockfile', pnpmLibrary({}, { 'pnpm-lock.yaml': lock.replace("'9.0'", "'6.0'") })],
  ['patches', pnpmLibrary({}, { 'pnpm-lock.yaml': `${lock}patchedDependencies:\n  a: b\n` })],
  ['configuration dependencies', pnpmLibrary({}, { 'pnpm-lock.yaml': prelude + lock })],
  [
    'no runtime dependencies',
    pnpmLibrary({}, { 'pnpm-lock.yaml': lock.replace('    dependencies:', '    ignored:') }),
  ],
])('runs the build script of a pnpm library with %s', (_, project) => {
  assert.equal(lockedLibrary(project, 'auto', false, assert.fail), undefined)
})

test('runs the build script on request, for a consumer and for incomplete locks', () => {
  assert.equal(lockedLibrary(pnpmLibrary(), 'run', false, assert.fail), undefined)
  assert.equal(lockedLibrary(pnpmLibrary(), 'skip', false, assert.fail), undefined)
  assert.equal(lockedLibrary(pnpmLibrary(), 'auto', true, assert.fail), undefined)
  for (const [text, reason] of [
    [lock.replace('  router@4.0.0: {}', '  router@5.0.0: {}'), 'Missing pnpm snapshot'],
    [lock.replaceAll(integrity, 'sha1-abc'), 'Missing SHA-512 integrity'],
    [lock.replace('link:shared', 'link:../shared'), 'Invalid pnpm workspace link'],
  ] as const) {
    const messages: string[] = []
    const project = pnpmLibrary({}, { 'pnpm-lock.yaml': text })
    const found = lockedLibrary(project, 'auto', false, (message) => {
      messages.push(message)
    })
    assert.equal(found, undefined)
    assert.ok(messages.join('').includes(reason), messages.join(''))
  }
})

const script = async () => await Promise.resolve('dist')
const bundle = async () => await Promise.resolve('bundle')
const broken = async () => await Promise.reject(new Error('Could not resolve "./generated"'))
test('runs the script only without a source entry or after its bundle fails', async () => {
  const messages: string[] = []
  const log = (message: string) => {
    messages.push(message)
  }
  const entries = ['src/index.ts']
  assert.deepEqual(await sourceFirst(entries, bundle, script, log), { bundle: 'bundle' })
  assert.deepEqual(await sourceFirst([], bundle, script, log), { generated: 'dist' })
  assert.equal(messages.length, 0)
  assert.deepEqual(await sourceFirst(entries, broken, script, log), { generated: 'dist' })
  assert.deepEqual(messages, [
    'Could not bundle src/index.ts. Running the build script. Could not resolve "./generated"',
  ])
})

const GENERATED = /Could not resolve "\.\/generated"/u
test('without a guest for the script, bundles the source and reports why that failed', async () => {
  const entries = ['src/index.ts']
  assert.deepEqual(await sourceFirst(entries, bundle, undefined, assert.fail), { bundle: 'bundle' })
  assert.deepEqual(await sourceFirst([], bundle, undefined, assert.fail), {})
  await assert.rejects(sourceFirst(entries, broken, undefined, assert.fail), GENERATED)
})

const UNFOLLOWED = /^Error: Could not follow the runtime dependencies\. /u
test.each<[string, ReturnType<typeof pnpmLibrary>]>([
  ['an unresolved dependency', pnpmLibrary({ dependencies: { server: '1', missing: '2' } })],
  ['configuration dependencies', pnpmLibrary({}, { 'pnpm-lock.yaml': prelude + lock })],
  [
    'unknown syntax',
    pnpmLibrary({}, { 'pnpm-lock.yaml': lock.replace('packages:', 'packages: &a') }),
  ],
])('reports a locked library with %s if no script can run', (_, project) => {
  assert.throws(() => lockedLibrary(project, 'auto', false, assert.fail, false), UNFOLLOWED)
})
