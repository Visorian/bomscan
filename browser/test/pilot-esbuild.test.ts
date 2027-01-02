import { spyOn, test } from 'bun:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'

import { array, fields, parse, string } from '../../shared/json.ts'
import * as compiler from '../pilot/esbuild.ts'
import { file, link } from '../pilot/go-fs.ts'
import type { FileData } from '../pilot/go-fs.ts'
import { buildJS } from '../pilot/javascript.ts'
import { extractUncompressedTarEntries } from '../pilot/tar-manifests.ts'
import { bundledPackages, project, registry, textFiles } from './npm-fixture.ts'

const decoder = new TextDecoder()
const wasm = Bun.file(fileURLToPath(import.meta.resolve('esbuild-wasm/esbuild.wasm')))
const module = await WebAssembly.compile(await wasm.arrayBuffer())
const npm = await registry()

function diskOf(entries: Record<string, string | FileData>) {
  return new Map(
    Object.entries(entries).map(([path, value]) => [
      path,
      typeof value === 'string' ? file(new TextEncoder().encode(value)) : value,
    ]),
  )
}

function read(disk: ReadonlyMap<string, FileData>, path: string) {
  const entry = disk.get(path)
  assert.ok(entry, `Missing ${path}`)
  return decoder.decode(entry.data.subarray(0, entry.size))
}

test('reports the real path behind relative, absolute and directory links', async () => {
  const disk = diskOf({
    '/p/src/index.js': 'import "relative"\nimport "absolute"\nimport "./linked/deep/file.js"\n',
    '/p/node_modules/relative': link('../store/relative@1/node_modules/relative'),
    '/p/node_modules/absolute': link('/p/store/absolute@2/node_modules/absolute'),
    '/p/store/relative@1/node_modules/relative/index.js': 'import "sibling"',
    '/p/store/relative@1/node_modules/sibling': link('../../../src/../store/sibling@3'),
    '/p/store/sibling@3/index.js': 'console.log("sibling")',
    '/p/store/absolute@2/node_modules/absolute/index.js': 'console.log("absolute")',
    '/p/src/linked': link('../other'),
    '/p/other/deep/file.js': 'console.log("directory")',
  })
  const { success, diagnostics, metafile } = await compiler.esbuild(module, disk, '/p', [
    './src/index.js',
    '--bundle',
    '--sourcemap',
    '--metafile',
    '--outdir=/out',
  ])
  assert.ok(success, diagnostics)
  const inputs = [
    'other/deep/file.js',
    'src/index.js',
    'store/absolute@2/node_modules/absolute/index.js',
    'store/relative@1/node_modules/relative/index.js',
    'store/sibling@3/index.js',
  ]
  const graph = fields(compiler.bundleGraph(metafile))
  assert.deepEqual([...fields(graph.get('inputs')).keys()].toSorted(), inputs)
  const sources = array(fields(parse(read(disk, '/out/index.js.map'))).get('sources'))
  assert.deepEqual(
    sources.map((source) => string(source).replace('../p/', '')).toSorted(),
    inputs.filter((path) => !path.includes('relative') && path !== 'src/index.js'),
  )
  assert.ok(read(disk, '/out/index.js').includes('// store/sibling@3/index.js'))
})

test('a link loop fails the bundle and leaves the Go globals of the worker alone', async () => {
  interface Globals {
    readonly Go?: unknown
    readonly fs?: unknown
    readonly path?: unknown
    readonly process?: unknown
  }
  const now = () => {
    const { Go, fs, path, process }: Globals = globalThis
    return { Go, fs, path, process }
  }
  const absent = now()
  // Stand-ins for what the scanner's wasm_exec.js leaves in the worker.
  const before = { ...absent, Go: {}, fs: {}, path: {} }
  Object.assign(globalThis, before)
  const disk = diskOf({
    '/p/index.js': 'import "loop"',
    '/p/node_modules/loop': link('other'),
    '/p/node_modules/other': link('loop'),
  })
  function checkGlobals() {
    const after = now()
    assert.ok(after.Go === before.Go && after.fs === before.fs)
    assert.ok(after.path === before.path && after.process === before.process)
  }
  const args = ['--bundle', '--outdir=/out', '--color=false']
  const failed = await compiler.esbuild(module, disk, '/p', ['./index.js', ...args])
  assert.equal(failed.success, false)
  assert.ok(failed.diagnostics.includes('Could not resolve "loop"'), failed.diagnostics)
  checkGlobals()
  const invalid = await compiler.esbuild(module, disk, '/p', ['--unknown'])
  assert.equal(invalid.success, false)
  assert.ok(invalid.diagnostics.includes('--unknown'), invalid.diagnostics)
  checkGlobals()
  Object.assign(globalThis, absent)
})

test('passes more arguments than the loader of a Go program accepts', async () => {
  const paths = Array.from(
    { length: 400 },
    (_, i) => `routes/${'segment/'.repeat(5)}${String(i)}.js`,
  )
  const disk = diskOf(Object.fromEntries(paths.map((path) => [`/p/${path}`, 'export {}'])))
  const entries = paths.map((path) => `./${path}`)
  assert.ok(entries.join('\0').length > 16 * 1024)
  const { success, diagnostics } = await compiler.esbuild(module, disk, '/p', [
    ...entries,
    '--outdir=/out',
  ])
  assert.ok(success, diagnostics)
  assert.equal(
    [...disk.keys()].filter((path) => path.startsWith('/out/') && path.endsWith('.js')).length,
    400,
  )
})

const ignored = () => {}
async function bundle(
  files: Map<string, Uint8Array>,
  mode: Parameters<typeof buildJS>[3],
  log: (message: string) => void = ignored,
) {
  const original = globalThis.fetch
  // The registry serves the same compiler in an archive, which a test without a network lacks.
  const loading = spyOn(compiler, 'loadEsbuild')
  loading.mockResolvedValue(module)
  const requests: string[] = []
  globalThis.fetch = async (input) => {
    const url = input instanceof Request ? input.url : String(input)
    requests.push(url)
    const tarball = npm.tarballs.get(url)
    return await Promise.resolve(new Response(tarball, { status: tarball ? 200 : 404 }))
  }
  try {
    const { archive, warnings } = await buildJS(files, '', log, mode)
    const entries = extractUncompressedTarEntries(archive, { filter: () => true })
    const text = (path: string) => decoder.decode(entries.get(path))
    return { paths: [...entries.keys()].toSorted(), text, warnings, requests }
  } finally {
    globalThis.fetch = original
    loading.mockRestore()
  }
}

// The scanner drops the peer suffix, which only keeps the directories apart.
const PEERS = /\+[\da-f]{16}$/u
const bundled = [
  '@scope+widget@1.0.0',
  'dup@1.0.0',
  'dup@2.0.0',
  'host@1.0.0',
  'host@2.0.0',
  'plugin@1.0.0',
  'plugin@1.0.0',
  'two@1.0.0',
]
function checkPackages(text: string) {
  assert.deepEqual(
    bundledPackages(text).map((id) => id.replace(PEERS, '')),
    bundled,
  )
}

test.each<['bundle' | 'pinned']>([['bundle'], ['pinned']])(
  'keeps versions and peer contexts apart in %s mode',
  async (mode) => {
    const { paths, text, warnings, requests } = await bundle(project(npm.lock, {}), mode)
    assert.deepEqual(paths, ['src/index.mjs', 'src/index.mjs.map'])
    checkPackages(text('src/index.mjs'))
    checkPackages(text('src/index.mjs.map'))
    assert.deepEqual(warnings, [])
    assert.equal(
      requests.some((url) => url.includes('unused')),
      false,
    )
  },
)

const routes = {
  'app/api/route.ts':
    'import "../../src/index.ts"\nimport { NextResponse } from "next/server"\nimport generated from "@/generated/client"\nexport const GET = () => NextResponse.json(generated)\n',
  'app/other/route.ts': 'import "dup"\nexport const GET = 1\n',
  'tsconfig.json': '{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}',
}
const next = { next: '16.0.0', dup: '1.0.0' }
const prelude = `lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.30.1
        version: 12.30.1
---
`
// pnpm writes an explicit key for a long peer context.
const PEER_KEY = /^ {2}(?<key>plugin@1\.0\.0\(.*\)):\n {4}/gmu
test.each<[string, (lock: string) => string]>([
  ['one document', (lock) => lock],
  ['a prelude for the package manager', (lock) => prelude + lock],
  ['explicit keys', (lock) => lock.replaceAll(PEER_KEY, '  ? $<key>\n  : ')],
])(
  'bundles locked routes around an unresolved alias from a lockfile with %s',
  async (_, change) => {
    const messages: string[] = []
    const files = project(change(npm.lock), { dependencies: next }, routes)
    const { paths, text, requests } = await bundle(files, 'install', (message) => {
      messages.push(message)
    })
    const route = text('routes/app/api/route.js')
    assert.ok(route.includes('from "@/generated/client"'))
    assert.ok(route.includes('from "next/server"'))
    const scripts = paths.filter((path) => path.endsWith('.js'))
    checkPackages(scripts.map((path) => text(path)).join('\n'))
    const graph = fields(parse(text('routes.json')))
    assert.deepEqual(
      [...fields(graph.get('outputs')).keys()]
        .map((path) => path.replace('../../output/', ''))
        .toSorted(),
      paths.filter((path) => path.startsWith('routes/')),
    )
    const external = [...fields(graph.get('outputs')).values()]
      .flatMap((output) => array(fields(output).get('imports')))
      .filter((item) => fields(item).get('external') === true)
      .map((item) => string(fields(item).get('path')))
    assert.deepEqual(external.toSorted(), ['@/generated/client', 'next/server'])
    assert.ok(
      messages.includes('Bundling locked packages. Leaving next, @/generated/client external.'),
    )
    assert.equal(
      messages.some((message) => message.includes('guest')),
      false,
    )
    // A locked install fetches every package of the lockfile, whether or not a route uses it.
    assert.equal(requests.length, npm.tarballs.size)
  },
)

test.each<[string, (lock: string) => string, RegExp]>([
  [
    'configuration dependencies',
    (lock) => prelude.replace('{}', '\n      hooks:\n        version: 1.0.0') + lock,
    /configDependencies/u,
  ],
  ['a third document', (lock) => `${prelude}${lock}---\n${lock}`, /YAML documents/u],
  [
    'patched dependencies',
    (lock) => `${lock}patchedDependencies:\n  dup: a.patch\n`,
    /without patched dependencies/u,
  ],
  [
    'a wrong integrity',
    (lock) => lock.replaceAll(/sha512-[^}]{80}/gu, (sri) => `sha512-${'A'.repeat(sri.length - 7)}`),
    /Integrity check failed/u,
  ],
  ['a weak integrity', (lock) => lock.replaceAll('sha512-', 'sha1-'), /SHA-512 integrity/u],
  ['a list instead of a mapping', () => '- a\n- b\n', /Expected an object/u],
  [
    'a list of configuration dependencies',
    (lock) => prelude.replace(': {}', ':\n      - hooks') + lock,
    /Expected an object, found an array/u,
  ],
  ['an anchor', (lock) => lock.replace('packages:', 'packages: &all'), /Unsupported YAML.*&all/u],
])('refuses to bundle routes from a lockfile with %s', async (_, change, reason) => {
  const files = project(change(npm.lock), { dependencies: next }, routes)
  await assert.rejects(bundle(files, 'install'), reason)
})

const DUP_END = /(?<=dup@1\.0\.0:\n.*)\n/u
test('bundles a guarded import of a package with platform lists and comments', async () => {
  const lock = npm.lock.replace(
    DUP_END,
    '\n    os: [linux] # target\n    cpu: []\n    libc:\n      - musl\n',
  )
  assert.notEqual(lock, npm.lock)
  const guarded = { 'app/api/route.ts': 'try { require("dup") } catch {}\nexport const GET = 1\n' }
  const files = project(lock, { dependencies: next }, guarded)
  const { text } = await bundle(files, 'install')
  assert.deepEqual(
    bundledPackages(text('routes/app/api/route.js')).map((id) => id.replace(PEERS, '')),
    ['dup@1.0.0'],
  )
})

const TOO_LARGE = /dependency graph is too large/u
test('stops before it copies an oversized dependency graph', async () => {
  const disk = diskOf({ '/p/index.js': `import "${'a'.repeat(18 * 1024 ** 2)}"` })
  const args = ['./index.js', '--bundle', '--packages=external', '--metafile', '--outdir=/out']
  await assert.rejects(compiler.esbuild(module, disk, '/p', args), TOO_LARGE)
})

const MISSING_PIN = /Missing pnpm lockfile pin for extra@1\.0\.0\./u
test('a pinned library never fetches a package that its lockfile lacks', async () => {
  const files = project(npm.lock, { dependencies: { extra: '1.0.0' } })
  files.set('src/index.ts', new TextEncoder().encode('import "extra"'))
  await assert.rejects(bundle(files, 'pinned'), MISSING_PIN)
})

const UNDECLARED = /Could not resolve "undeclared"/u
const SYNTAX = /Expected identifier but found "="/u
test('explains undeclared packages and syntax errors with the output of esbuild', async () => {
  for (const [source, reason] of [
    ['import "undeclared"', UNDECLARED],
    ['const = 1', SYNTAX],
  ] as const) {
    const files = project(npm.lock, {}, { 'src/index.ts': source })
    // oxlint-disable-next-line no-await-in-loop -- both bundles replace the same globals.
    await assert.rejects(bundle(files, 'bundle'), reason)
  }
})

test('leaves a guarded import external and warns when nothing provides the package', async () => {
  const files = textFiles({
    'package.json': '{"name":"demo","type":"module","optionalDependencies":{"missing":"1.0.0"}}',
    'src/index.ts': 'try { require("missing") } catch {}',
  })
  const { text, warnings } = await bundle(files, 'bundle')
  assert.ok(text('src/index.mjs').includes('"missing"'))
  assert.equal(warnings.length, 1)
  assert.ok(warnings.join('').startsWith('Leaving missing external.'))
})
