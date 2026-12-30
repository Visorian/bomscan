import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { MemoryFs } from 'unkernel/web'

import {
  copiedScripts,
  generatedFiles,
  hasProjectBuild,
  scriptMode,
  stageFiles,
  unrunScript,
} from '../pilot/project-script.ts'
import { targetFor } from '../pilot/target.ts'

const encoder = new TextEncoder()
test('selects a project script only for an installable build', () => {
  const manifest = { dependencies: {}, scripts: { build: 'node compile.mjs' } }
  const project = new Map([['package.json', encoder.encode(JSON.stringify(manifest))]])
  assert.ok(hasProjectBuild(project))
  project.set(
    'package.json',
    encoder.encode(JSON.stringify({ ...manifest, devDependencies: { compiler: '^1' } })),
  )
  assert.equal(hasProjectBuild(project), false)
  project.set('package-lock.json', encoder.encode('{"lockfileVersion":3,"packages":{}}'))
  assert.ok(hasProjectBuild(project))
  project.set('package.json', encoder.encode('{"scripts":{"test":"node test.js"}}'))
  assert.equal(hasProjectBuild(project), false)
})

test('a full build runs every supported script and otherwise falls back to the automatic scan', () => {
  const build = { directory: '', entry: '', ref: '', repository: 'org/app' }
  const project = new Map([
    ['package.json', encoder.encode('{"dependencies":{"a":"1"},"scripts":{"build":"tsc"}}')],
    ['package-lock.json', encoder.encode('{"lockfileVersion":3,"packages":{}}')],
  ])
  assert.equal(scriptMode({ ...build, scripts: 'run' }, hasProjectBuild(project)), 'run')
  assert.equal(
    scriptMode({ ...build, scripts: 'run', entry: 'a.js' }, hasProjectBuild(project)),
    'auto',
  )
  assert.equal(scriptMode({ ...build, scripts: 'skip' }, hasProjectBuild(project)), 'skip')
  assert.equal(scriptMode(build, hasProjectBuild(project)), 'auto')
  assert.equal(unrunScript(project, 'build', true), 'skipped')
  assert.equal(unrunScript(project, 'build', false), 'unsupported')
  project.delete('package-lock.json')
  assert.equal(scriptMode({ ...build, scripts: 'run' }, hasProjectBuild(project)), 'auto')
  // The result still has to say that this script did not run.
  assert.equal(unrunScript(project, 'build', true), 'unsupported')
  assert.equal(unrunScript(new Map(), 'build', true), 'none')
})

test('unsupported lockfiles never offer to run the project build', () => {
  const manifest = { scripts: { build: 'tsc' }, packageManager: 'pnpm@10.0.0' }
  const project = new Map([['package.json', encoder.encode(JSON.stringify(manifest))]])
  for (const lock of [
    { lockfileVersion: 1 },
    { lockfileVersion: 3, packages: { '': { workspaces: ['apps/*'] } } },
    { lockfileVersion: 2, packages: { 'node_modules/lib': { link: true } } },
  ]) {
    project.set('package-lock.json', encoder.encode(JSON.stringify(lock)))
    assert.equal(hasProjectBuild(project), false)
    assert.equal(unrunScript(project, 'build', true), 'unsupported')
  }
  project.delete('package-lock.json')
  for (const lock of [
    "lockfileVersion: '6.0'",
    "lockfileVersion: '9.0'\npatchedDependencies:\n  a: b",
  ]) {
    project.set('pnpm-lock.yaml', encoder.encode(lock))
    assert.equal(hasProjectBuild(project), false)
    assert.equal(unrunScript(project, 'build', true), 'unsupported')
  }
})

const empty = /did not create/u
test('exports regular output files and keeps the original Go module and sources', () => {
  const src = new MemoryFs()
  const inputs = new Map([
    ['main.go', encoder.encode('package main')],
    ['static/index.html', encoder.encode('old')],
    ['readme.md', encoder.encode('unchanged')],
  ])
  src.writeFile('main.go', 'rewritten input')
  src.writeFile('readme.md', 'unchanged')
  src.writeLink('dist/guest', '/bin/bun')
  src.writeFile('node_modules/.cache/dep.js', 'dependency')
  src.writeFile('.cache/trace', 'log')
  src.writeFile('public/go.mod', 'module example.test/other')
  src.writeFile('vendor/example.test/injected.js', 'vendor')
  src.writeFile('added.go', 'source')
  assert.throws(() => generatedFiles(src, inputs, true), empty)
  src.writeFile('static/index.html', 'new')
  src.writeFile('static/assets/styles.css', 'body{}')
  src.writeFile('static/main.js', 'console.log(42)')
  const go = generatedFiles(src, inputs, true)
  assert.deepEqual([...go.files].toSorted(), [
    'static/assets/styles.css',
    'static/index.html',
    'static/main.js',
  ])
  assert.equal(go.size, encoder.encode('newbody{}console.log(42)').length)
  const js = generatedFiles(src, inputs, false).files
  assert.ok(js.has('added.go'))
  assert.equal(js.has('dist/guest'), false)
  assert.equal(js.has('readme.md'), false)
  assert.ok(js.has('static/index.html'))
})

test('runs a declared Dockerfile script even when there is no default build', () => {
  const files = new Map([
    ['package.json', encoder.encode('{"scripts":{"assemble:web":"node compile.mjs"}}')],
  ])
  assert.equal(hasProjectBuild(files), false)
  assert.ok(hasProjectBuild(files, 'assemble:web'))
  assert.equal(hasProjectBuild(files, 'missing'), false)
})

test('activates pnpm only for locked builds that declare an exact pnpm version', () => {
  const pkg = {
    scripts: { build: 'pnpm -r run compile' },
    dependencies: { dependency: '1.0.0' },
    packageManager: 'pnpm@12.3.4',
  }
  const files = new Map([['package.json', encoder.encode(JSON.stringify(pkg))]])
  assert.equal(hasProjectBuild(files), false)
  files.set('pnpm-lock.yaml', encoder.encode("lockfileVersion: '9.0'"))
  assert.ok(hasProjectBuild(files))
  files.set(
    'package.json',
    encoder.encode(JSON.stringify({ ...pkg, packageManager: 'npm@11.0.0' })),
  )
  assert.equal(hasProjectBuild(files), false)
})

test('applies local Dockerfile copies and defaults only when the project script runs', () => {
  const files = new Map([
    ['src/main.ts', encoder.encode('import "./config.ts"')],
    ['docker/config.ts', encoder.encode('export const port = 8000')],
  ])
  const bytes = encoder.encode(
    JSON.stringify({
      script: 'build:docker',
      scriptEnv: { PORT: '8000' },
      scriptCopies: [{ source: 'docker/config.ts', path: 'src' }],
    }),
  )
  const auto = targetFor(files, '', bytes)
  assert.deepEqual(auto.environment, { PORT: '8000' })
  assert.equal(targetFor(files, 'src/main.ts', bytes).environment, undefined)
  const { source: staged, baseline } = stageFiles(files, new Set(), auto.copies)
  assert.equal(staged.readText('src/config.ts'), 'export const port = 8000')
  assert.equal(files.has('src/config.ts'), false)
  assert.throws(() => generatedFiles(staged, baseline, false), empty)
  staged.writeFile('src/config.ts', 'generated')
  assert.deepEqual([...generatedFiles(staged, baseline, false).files.keys()], ['src/config.ts'])
})

test('leaves committed node_modules out of the build and keeps similar names', () => {
  const files = new Map(
    [
      'node_modules/tool/index.js',
      'test/fixture/node_modules/@fixture/lib/index.js',
      'test/fixture/package.json',
      'test/node_modules.ts',
    ].map((path) => [path, encoder.encode(path)]),
  )
  const { source } = stageFiles(files, new Set(), [])
  assert.equal(source.exists('node_modules'), false)
  // The pnpm install rejects a workspace package that already has this directory.
  assert.equal(source.exists('test/fixture/node_modules'), false)
  assert.ok(source.exists('test/fixture/package.json'))
  assert.ok(source.exists('test/node_modules.ts'))
})

test('exports generated deployment trees only below paths copied from the build stage', () => {
  const files = new Map([['src/index.ts', encoder.encode('source')]])
  const recipe = encoder.encode(
    JSON.stringify({
      script: 'build',
      scriptOutputs: ['.site/server', '.site/static', 'dist', 'src'],
    }),
  )
  const target = targetFor(files, '', recipe)
  const { source } = stageFiles(files, new Set(), [])
  source.writeFile('.site/server/.output/app.js', 'bundle')
  source.writeFile('.site/server/node_modules/.pnpm/lib/package.json', 'dependency')
  source.writeFile('.site/static/index.css', 'css')
  source.writeFile('.site/server-old/log', 'unrelated')
  source.writeFile('.site/.cache/trace', 'unrelated')
  source.writeFile('dist/.hidden/app.js', 'bundle')
  source.writeFile('dist/main.js', 'bundle')
  source.writeFile('src/node_modules/tool/package.json', 'workspace install')
  source.writeFile('node_modules/.cache/tool.js', 'cache')
  source.writeLink('.site/server/link', '/bin/bun')
  const output = generatedFiles(source, files, false, target.outputs).files
  assert.deepEqual([...output.keys()].toSorted(), [
    '.site/server/.output/app.js',
    '.site/server/node_modules/.pnpm/lib/package.json',
    '.site/static/index.css',
    'dist/.hidden/app.js',
    'dist/main.js',
  ])
  assert.deepEqual(
    [...generatedFiles(source, files, true, target.outputs).files.keys()],
    ['dist/main.js'],
  )
  assert.deepEqual(
    [
      ...generatedFiles(
        source,
        files,
        false,
        targetFor(files, 'src/index.ts', recipe).outputs,
      ).files.keys(),
    ],
    ['dist/main.js'],
  )
})

test('exports Vite license reports without other private files or Go inputs', () => {
  const src = new MemoryFs()
  const files = new Map([['old/.vite/license.md', encoder.encode('unchanged')]])
  for (const path of [
    'dist/main.js',
    'dist/.vite/license.md',
    'packages/web/dist/.vite/license.json',
    'dist/.vite/manifest.json',
    'dist/.vite/deps/license.md',
    'dist/.hidden/license.md',
    'linked/.vite/cache.js',
    'file/.vite',
    '.vite/deps/dep.js',
    '.site/.vite/license.md',
    'node_modules/.vite/license.md',
    'node_modules/lib/dist/.vite/license.md',
  ]) {
    src.writeFile(path, 'generated')
  }
  src.writeFile('old/.vite/license.md', 'unchanged')
  src.writeFile('.site/server/app.js', 'bundle')
  src.writeLink('linked/.vite/license.md', '../../dist/main.js')
  src.writeLink('alias/.vite', '../dist/.vite')
  const reports = ['dist/.vite/license.md', 'dist/main.js', 'packages/web/dist/.vite/license.json']
  const js = generatedFiles(src, files, false)
  assert.deepEqual([...js.files].toSorted(), reports)
  assert.deepEqual(js.links, [])
  const selected = generatedFiles(src, files, false, ['.site/server'])
  assert.deepEqual([...selected.files].toSorted(), ['.site/server/app.js', ...reports])
  assert.deepEqual(selected.links, [])
  assert.deepEqual([...generatedFiles(src, files, true).files], ['dist/main.js'])
})

test('keeps relative links to exported files and directories within a new deployment tree', () => {
  const src = new MemoryFs()
  src.writeFile('.out/server/store/example/package.json', '{"name":"example","version":"1.0.0"}')
  src.writeFile('.out/assets/index.css', 'css')
  src.writeLink('.out/server/node_modules/example', '../store/example')
  src.writeLink('.out/server/manifest', './store/example/package.json')
  src.writeLink('.out/server/absolute', '/tmp/project/.out/server/store/example')
  src.writeLink('.out/server/escape', '../../.out/server/store/example')
  src.writeLink('.out/server/missing', 'store/absent')
  src.writeLink('.out/server/other', '../assets/index.css')
  src.writeLink('.out/server/through', 'node_modules/example/package.json')
  src.writeLink('.out/server/indirect', 'absolute/../example')
  src.writeLink('.out/server/loop', '.')
  src.writeLink('.out/server/store/self', '../store')
  src.writeLink('.out/server/chain', 'manifest')
  const result = generatedFiles(src, new Map(), false, ['.out/server', '.out/assets'])
  assert.deepEqual(result.links.toSorted(), [
    '.out/server/manifest',
    '.out/server/node_modules/example',
  ])
})

const goFileLimit = /10,000 files/u
const archiveFileLimit = /50,000 files/u
test('allows large script exports while keeping the Go input count bounded', () => {
  const src = new MemoryFs()
  for (let index = 0; index <= 10000; index++) {
    src.writeFile(`dist/${String(index)}`, 'x')
  }
  const files = new Map<string, Uint8Array>()
  assert.equal(generatedFiles(src, files, false).files.size, 10001)
  assert.throws(() => generatedFiles(src, files, true), goFileLimit)
  for (let index = 10001; index <= 50000; index++) {
    src.writeFile(`dist/${String(index)}`, '')
  }
  assert.throws(() => generatedFiles(src, files, false), archiveFileLimit)
})

test('finds generated scripts and maps copied from the repository or installed packages by content', async () => {
  const root = 'node_modules/.pnpm/'
  const source = new MemoryFs()
  const lib = `${root}0/node_modules/lib/dist`
  source.writeFile(`${lib}/lib.umd.js`, 'prebuilt')
  source.writeFile(`${lib}/lib.umd.js.map`, '{"version":3}')
  source.writeFile(`${lib}/main.js`, 'original')
  source.writeFile(`${lib}/edited.js`, 'before')
  source.writeFile(`${lib}/style.css`, 'body{}')
  source.writeFile(`${lib}/empty.js`, '')
  const started = Date.now()
  await new Promise((resolve) => {
    setTimeout(resolve, 5)
  })
  // The build edits a package and keeps its own output in a cache.
  source.writeFile(`${lib}/edited.js`, 'edited')
  source.writeFile(`${root}0/node_modules/tool/.cache/app.js`, 'compiled')
  source.writeFile('node_modules/.cache/app.js', 'compiled')
  const outputs = {
    'dist/vendored.js': 'checked in',
    'dist/vendor.js': 'prebuilt',
    'public/renamed.mjs': 'prebuilt',
    'dist/vendor.js.map': '{"version":3}',
    'dist/main.js': 'modified',
    'dist/edited.js': 'edited',
    'dist/app.js': 'compiled',
    'dist/style.css': 'body{}',
    'dist/empty.js': '',
  }
  for (const [path, text] of Object.entries(outputs)) {
    source.writeFile(path, text)
  }
  const inputs = new Map([['public/original.js', encoder.encode('checked in')]])
  const copied = await copiedScripts(source, Object.keys(outputs), source, root, started, inputs)
  assert.deepEqual(copied.toSorted(), [
    'dist/vendor.js',
    'dist/vendor.js.map',
    'dist/vendored.js',
    'public/renamed.mjs',
  ])
})
