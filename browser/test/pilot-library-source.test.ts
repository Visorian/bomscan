import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { librarySource, sourceFirst } from '../pilot/library-source.ts'

const encoder = new TextEncoder()

function library(scripts: Record<string, string>, extra: Record<string, string> = {}) {
  const manifest = { name: 'demo', exports: './dist/index.mjs', scripts }
  const contents = { 'package.json': JSON.stringify(manifest), 'src/index.ts': '', ...extra }
  return new Map(Object.entries(contents).map(([path, text]) => [path, encoder.encode(text)]))
}

// The build scripts of the libraries in issue 52.
test.each([
  ['tshy'],
  ['unbuild'],
  ['automd && unbuild'],
  ['tsc'],
  ['obuild'],
  ['tsdown'],
  ['ts-scripts build'],
  ['rimraf dist && tsc -p tsconfig.build.json && cp -r assets dist'],
])('bundles the source of a library built with %s', (build) => {
  assert.deepEqual(librarySource(library({ build }), 'auto', false), ['src/index.ts'])
})

const chained = {
  prebuild: 'shx rm -rf dist',
  build: 'pnpm run prebuild && pnpm run "/^build:.*/" && pnpm run postbuild',
  'build:base': 'rollup -c',
  'build:vanilla': 'rollup -c --config-vanilla',
  postbuild: 'pnpm run patch && pnpm run copy',
  patch: String.raw`node -e "require('shelljs').sed('-i',/ from '(\\.[^']+)';$/,'x','dist/a.d.ts')"`,
  copy: 'shx cp -r dist/src/* dist && shx rm -rf dist/{src,tests} && json -I -f dist/package.json -e "this.private=false"',
}

test('follows package scripts that only compile and then edit the output', () => {
  assert.deepEqual(librarySource(library(chained), 'auto', false), ['src/index.ts'])
})

test.each<[string, Record<string, string>]>([
  ['a project program', { build: 'tsc && node scripts/assets.mjs' }],
  ['an unknown tool', { build: 'prisma generate && tsc' }],
  ['a server framework', { build: 'nitro build' }],
  ['inline code before the compiler', { build: 'node -e "generate()" && tsc' }],
  ['copied compiler input', { build: 'cp templates/a.ts src/a.ts && tsc' }],
  ['a pre script', { prebuild: 'node generate.mjs', build: 'tsc' }],
  ['a post script', { build: 'tsc', postbuild: 'node pack.mjs' }],
  ['a selected script', { ...chained, 'build:wasm': 'wasm-pack build' }],
  ['a missing script', { build: 'npm run compile' }],
  ['a script that calls itself', { build: 'npm run build && tsc' }],
  ['a second shell command', { build: 'tsc; node generate.mjs' }],
  ['a command substitution', { build: 'tsc -p $(node config.mjs)' }],
  ['no compiler', { build: 'automd' }],
  ['a server that starts the output', { build: 'tsc', start: 'node dist/index.mjs' }],
])('runs the build script for %s', (_, scripts) => {
  assert.deepEqual(librarySource(library(scripts), 'auto', false), [])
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
