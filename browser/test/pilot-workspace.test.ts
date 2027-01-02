import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { libraryPins, workspacePlan, workspacePins } from '../pilot/pnpm-workspace.ts'
import { productionFiles } from '../pilot/production-files.ts'
import { extractUncompressedTarEntries, packGzipTar } from '../pilot/tar-manifests.ts'

const integrity = `sha512-${'a'.repeat(86)}==`
const lock = `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      tool:
        version: 3.0.0
  packages/one:
    dependencies:
      shared:
        version: link:../two
      other:
        version: link:../other
      alias:
        version: real@1.2.0(tool@3.0.0)
  packages/two:
    dependencies:
      local:
        version: link:../one
      base:
        version: 2.0.0
  packages/other:
    dependencies:
      tool:
        version: 3.0.0
packages:
  real@1.2.0:
    resolution: {integrity: ${integrity}}
    peerDependencies:
      tool: '*'
    peerDependenciesMeta:
      tool:
        optional: true
  base@2.0.0:
    resolution: {integrity: ${integrity}}
  native@1.0.0:
    resolution: {integrity: ${integrity}}
    os: ['!win32']
    cpu: ["x64"]
    libc: [glibc]
  other@1.0.0:
    resolution: {integrity: ${integrity}}
    cpu: [arm64]
  tool@3.0.0:
    resolution: {integrity: ${integrity}}
snapshots:
  real@1.2.0(tool@3.0.0):
    optionalDependencies:
      tool: 3.0.0
      native: 1.0.0
      other: 1.0.0
  real@1.2.0(tool@4.0.0):
    dependencies:
      tool: 3.0.0
  native@1.0.0: {}
  other@1.0.0: {}
  base@2.0.0: {}
  tool@3.0.0: {}
`

function plan(text: string, settings = '') {
  const files = new Map<string, Uint8Array>()
  const encode = new TextEncoder()
  files.set('package.json', encode.encode('{"private":true}'))
  files.set('pnpm-lock.yaml', encode.encode(text))
  files.set('pnpm-workspace.yaml', encode.encode(settings))
  for (const name of ['one', 'two', 'other']) {
    files.set(`packages/${name}/package.json`, encode.encode(JSON.stringify({ name })))
  }
  files.set(
    'packages/one/package.json',
    encode.encode('{"name":"one","peerDependencies":{"other":"workspace:*"}}'),
  )
  const project = workspacePlan(files)
  assert.ok(project)
  return project
}

test('the chosen pnpm package follows production links and exact snapshots for Linux x64', () => {
  const project = plan(lock)
  assert.deepEqual(
    project.options.map((item) => item.name),
    ['one', 'other', 'two'],
  )
  const pins = workspacePins(project, 'packages/one')
  assert.deepEqual([...pins.keys()].toSorted(), ['base@2.0.0', 'native@1.0.0', 'real@1.2.0'])
  assert.deepEqual([...workspacePins(project, 'packages/other').keys()], ['tool@3.0.0'])
})

test('root dev tools supply optional peers only when workspace resolution allows it', () => {
  const hashed = lock.replaceAll('(tool@3.0.0)', `(${'a'.repeat(32)})`)
  const isolated = plan(hashed, 'resolvePeersFromWorkspaceRoot: false')
  assert.equal(workspacePins(plan(hashed), 'packages/one').has('tool@3.0.0'), false)
  assert.equal(workspacePins(isolated, 'packages/one').has('tool@3.0.0'), true)
})

test('a dev-only peer is omitted only when every importer reaching the snapshot supplies it', () => {
  const local = lock.replace('  packages/one:\n', '').replace('  .:\n', '  packages/one:\n')
  const shared = local.replace(
    '  packages/two:\n    dependencies:',
    `  packages/two:
    dependencies:
      alias:
        version: real@1.2.0(tool@3.0.0)`,
  )
  assert.equal(workspacePins(plan(local), 'packages/one').has('tool@3.0.0'), false)
  assert.equal(workspacePins(plan(shared), 'packages/one').has('tool@3.0.0'), true)
})

const unavailable = /failed with HTTP 503/u
const missing = /Missing pnpm snapshot/u
test('a missing production edge cannot silently shrink a workspace SBOM', () => {
  const project = plan(lock.replace('base@2.0.0: {}', 'base@3.0.0: {}'))
  assert.throws(() => workspacePins(project, 'packages/one'), missing)
})

test('verified production archives retain nested package and native addon evidence', async () => {
  const encode = new TextEncoder()
  const archive = await packGzipTar([
    { path: 'package/package.json', bytes: encode.encode('{"name":"tool","version":"3.0.0"}') },
    {
      path: 'package/nested/package.json',
      bytes: encode.encode('{"name":"nested","version":"1.0.0"}'),
    },
    { path: 'package/launcher.EXE', bytes: encode.encode('MZ') },
    { path: 'package/bridge.dll', bytes: encode.encode('MZ') },
    { path: 'package/plugin.hpi', bytes: encode.encode('PK') },
    { path: 'package/tool.jar', bytes: encode.encode('PK') },
    { path: 'package/binding.node', bytes: new Uint8Array([0x7f, 69, 76, 70]) },
    { path: 'package/tool.js', bytes: encode.encode('export default 1') },
  ])
  const pins = workspacePins(plan(lock), 'packages/other')
  const { bytes: tar } = await productionFiles(
    pins,
    'pnpm',
    () => {},
    undefined,
    async () => archive,
  )
  const files = extractUncompressedTarEntries(tar, { filter: () => true })
  assert.deepEqual(
    [...files.keys()].map((path) => path.slice(path.indexOf('/tool/') + 6)).toSorted(),
    [
      'binding.node',
      'bridge.dll',
      'launcher.EXE',
      'nested/package.json',
      'package.json',
      'plugin.hpi',
      'tool.jar',
    ],
  )
})

test('a failed download stops the queue and the running downloads', async () => {
  const groups = new Map(
    Array.from({ length: 40 }, (_, index) => {
      const name = `tool-${String(index)}`
      const pin = { version: '3.0.0', url: `https://registry.npmjs.org/${name}`, sha512: '' }
      return [name, { name, pin, dirs: [`node_modules/${name}`] }]
    }),
  )
  const original = globalThis.fetch
  let started = 0
  let aborted = 0
  globalThis.fetch = async (_, init) => {
    started++
    if (started === 16) {
      return new Response(null, { status: 503 })
    }
    return await new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => {
        aborted++
        reject(new DOMException('Aborted', 'AbortError'))
      })
    })
  }
  try {
    await assert.rejects(
      productionFiles(groups, 'pnpm', () => {}),
      unavailable,
    )
    assert.equal(aborted, 15)
    assert.equal(started, 16)
  } finally {
    globalThis.fetch = original
  }
})

test('pnpm production archives keep bundle evidence and the script paired with a source map', async () => {
  const entries = {
    'package.json': '{"name":"tool","version":"3.0.0"}',
    'dist/tool.mjs': '// node_modules/.pnpm/decoder@1.2.0/node_modules/decoder/index.js\nrun()',
    'dist/index.cjs': 'run()',
    'dist/index.cjs.map': '{"sources":["node_modules/decoder/index.js"],"mappings":"AAAA"}',
    'dist/app.js': 'init()',
    'dist/app.js.map': String.raw`{"sources":["node_\u006dodules/decoder/index.js"],"mappings":"AAAA"}`,
    'dist/vendor/decoder.js': 'init()',
    'dist/unused.js': 'export default 0',
    'dist/unused.js.map': '{"sources":["src/test.js"]}',
    'dist/LICENSES.json': '{}',
  }
  const archive = await packGzipTar(
    Object.entries(entries).map(([path, text]) => ({
      path: `package/${path}`,
      bytes: new TextEncoder().encode(text),
    })),
  )
  const { bytes: tar } = await productionFiles(
    workspacePins(plan(lock), 'packages/other'),
    'pnpm',
    () => {},
    undefined,
    async () => archive,
  )
  const files = extractUncompressedTarEntries(tar, { filter: () => true })
  assert.deepEqual(
    [...files.keys()].map((path) => path.slice(path.indexOf('/tool/') + 6)).toSorted(),
    [
      'dist/LICENSES.json',
      'dist/app.js',
      'dist/app.js.map',
      'dist/index.cjs',
      'dist/index.cjs.map',
      'dist/tool.mjs',
      'dist/vendor/decoder.js',
      'package.json',
    ],
  )
})

test('the pnpm file limit keeps the manifest and reports omitted bundle evidence', async () => {
  const script = new TextEncoder().encode('// node_modules/lib/index.js')
  const archive = await packGzipTar([
    ...Array.from({ length: 10_000 }, (_, i) => ({
      path: `package/${String(i)}.js`,
      bytes: script,
    })),
    {
      path: 'package/package.json',
      bytes: new TextEncoder().encode('{"name":"tool","version":"3.0.0"}'),
    },
  ])
  const { bytes, warnings } = await productionFiles(
    workspacePins(plan(lock), 'packages/other'),
    'pnpm',
    () => {},
    undefined,
    async () => archive,
  )
  const files = extractUncompressedTarEntries(bytes, { filter: () => true })
  assert.equal(files.size, 1)
  assert.equal([...files.keys()][0]?.endsWith('/tool/package.json'), true)
  assert.equal(warnings.length, 1)
})

test('a root pnpm install selects Linux x64 glibc packages independently of the build guest', () => {
  const encode = new TextEncoder()
  const files = new Map([
    ['package.json', encode.encode('{"dependencies":{"alias":"npm:real@1.2.0"}}')],
    [
      'pnpm-lock.yaml',
      encode.encode(
        lock.replace(
          '    devDependencies:',
          '    dependencies:\n      alias:\n        version: real@1.2.0(tool@3.0.0)\n    devDependencies:',
        ),
      ),
    ],
  ])
  const pins = libraryPins(files, 'x64', 'glibc')
  assert.ok(pins)
  assert.equal(pins.has('native@1.0.0'), true)
  assert.equal(pins.has('other@1.0.0'), false)
  assert.equal(libraryPins(files)?.has('other@1.0.0'), true)
})
