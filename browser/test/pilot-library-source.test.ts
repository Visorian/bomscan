import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { librarySource, sourceFirst } from '../pilot/library-source.ts'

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
