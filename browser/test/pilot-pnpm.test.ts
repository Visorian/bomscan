import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'

import { MemoryFs } from 'unkernel/web'

import { pnpmInstall } from '../pilot/pnpm-install.ts'

function entry(path: string, text: string, type = '0', magic = 'ustar') {
  const data = Buffer.from(text)
  const header = Buffer.alloc(512)
  header.write(path)
  header.write('0000644', 100)
  header.write(data.length.toString(8).padStart(11, '0'), 124)
  header.fill(32, 148, 156)
  header.write(type, 156)
  header.write(magic, 257)
  if (magic === 'ustar  ') {
    header.write('00000000001', 345)
  }
  header.write(
    header
      .reduce((sum, byte) => sum + byte, 0)
      .toString(8)
      .padStart(6, '0'),
    148,
  )
  header[154] = 0
  return Buffer.concat([header, data], 512 + Math.ceil(data.length / 512) * 512)
}

function archive(
  name: string,
  bin = 'bin/tool.js',
  file = entry('package/./bin/tool.js', 'script'),
) {
  const json = JSON.stringify({ name, version: '1.0.0', bin })
  return gzipSync(Buffer.concat([entry('package/package.json', json), file, Buffer.alloc(1024)]))
}

function resolution(bytes: Uint8Array) {
  return { integrity: `sha512-${createHash('sha512').update(bytes).digest('base64')}` }
}

function project() {
  const source = new MemoryFs()
  source.writeFile('package.json', '{}')
  return source
}

async function install(
  source: MemoryFs,
  lock: unknown,
  tarballs: Map<string, Uint8Array>,
  bundleRoot?: string,
) {
  const original = globalThis.fetch
  const requests: string[] = []
  try {
    globalThis.fetch = async (input) => {
      const url = input instanceof Request ? input.url : String(input)
      requests.push(url)
      const bytes = tarballs.get(url)
      assert.ok(bytes, `Unexpected request for ${url}`)
      return new Response(bytes.slice())
    }
    await pnpmInstall(lock, source, () => {}, bundleRoot)
    return requests
  } finally {
    globalThis.fetch = original
  }
}

const local = (path: string) => path.slice('/tmp/project/'.length)
const pluginURL = 'https://registry.npmjs.org/plugin/-/plugin-1.0.0.tgz'
test('resolves versioned bundle dependencies inside the compiler mount without executable links', async () => {
  const source = project()
  const plugin = archive('plugin')
  const root = '/tmp/project/source'
  const lock = {
    lockfileVersion: '9.0',
    importers: { '.': { dependencies: { plugin: { version: '1.0.0' } } } },
    packages: { 'plugin@1.0.0': { resolution: resolution(plugin) } },
    snapshots: { 'plugin@1.0.0': {} },
  }
  await install(source, lock, new Map([[pluginURL, plugin]]), root)
  const target = source.readlink('node_modules/plugin')
  assert.ok(target.startsWith(`${root}/node_modules/.bun/plugin@1.0.0+`))
  assert.equal(source.readText(`${target.slice(root.length + 1)}/bin/tool.js`), 'script')
  assert.equal(source.exists('node_modules/.bin/plugin'), false)
})
test('isolates peers, preserves aliases and cycles, and installs only reachable musl packages', async () => {
  const source = project()
  source.writeFile('packages/app/package.json', '{}')
  const plugin = archive('plugin')
  const peer = archive('@org/peer')
  const lock = {
    lockfileVersion: '9.0',
    importers: {
      '.': { devDependencies: { plugin: { version: '1.0.0(@org/peer@1.0.0)' } } },
      'packages/app': { dependencies: { plugin: { version: '1.0.0' } } },
    },
    packages: {
      'plugin@1.0.0': { resolution: resolution(plugin) },
      '@org/peer@1.0.0': {
        resolution: resolution(peer),
        cpu: ['arm64'],
        libc: ['musl'],
        os: ['linux'],
      },
      'other@1.0.0': { libc: ['glibc'] },
      'unused@1.0.0': {},
    },
    snapshots: {
      'plugin@1.0.0(@org/peer@1.0.0)': {
        dependencies: { alias: '@org/peer@1.0.0' },
        optionalDependencies: { other: '1.0.0' },
      },
      'plugin@1.0.0': {},
      '@org/peer@1.0.0': { dependencies: { plugin: '1.0.0(@org/peer@1.0.0)' } },
      'other@1.0.0': { dependencies: { unused: '1.0.0' } },
      'unused@1.0.0': {},
    },
  }
  const requests = await install(
    source,
    lock,
    new Map([
      [pluginURL, plugin],
      ['https://registry.npmjs.org/@org/peer/-/peer-1.0.0.tgz', peer],
    ]),
  )
  assert.equal(requests.length, 2)
  const root = source.readlink('node_modules/plugin')
  const app = source.readlink('packages/app/node_modules/plugin')
  assert.notEqual(root, app)
  const sibling = local(root.slice(0, -'plugin'.length))
  const target = source.readlink(`${sibling}alias`)
  assert.ok(target.endsWith('/@org/peer'))
  assert.equal(source.readlink(`${local(target.slice(0, -'@org/peer'.length))}plugin`), root)
  assert.equal(source.exists(`${sibling}other`), false)
  assert.equal(source.readlink('node_modules/.bin/plugin'), `${root}/bin/tool.js`)
  assert.equal(source.readText(`${local(app)}/bin/tool.js`), 'script')
  assert.equal(source.stat(`${local(root)}/bin/tool.js`)?.mode, 0o755)
})

test('links declared workspaces including sibling imports without registry requests', async () => {
  const source = project()
  source.writeFile('packages/tool/package.json', '{"bin":{"run":"./cli.mjs"}}')
  source.writeFile('packages/client/package.json', '{}')
  await install(
    source,
    {
      lockfileVersion: '9.0',
      importers: {
        '.': { dependencies: { tool: { version: 'link:packages/tool' } } },
        'packages/tool': {},
        'packages/client': { dependencies: { tool: { version: 'link:../tool' } } },
      },
    },
    new Map(),
  )
  assert.equal(source.readlink('node_modules/tool'), '/tmp/project/packages/tool')
  assert.equal(
    source.readlink('packages/client/node_modules/.bin/run'),
    '/tmp/project/packages/tool/cli.mjs',
  )
})

test('links the root package and overridden directories outside the workspace', async () => {
  const source = project()
  const plugin = archive('plugin')
  source.writeFile('package.json', '{"bin":{"root":"./dist/cli.mjs"}}')
  source.writeFile('examples/app/package.json', '{}')
  source.writeFile('shims/parser/package.json', '{}')
  await install(
    source,
    {
      ...onePlugin(plugin),
      importers: {
        '.': { dependencies: { parser: { version: 'link:shims/parser' } } },
        'examples/app': {
          dependencies: { plugin: { version: '1.0.0' }, root: { version: 'link:../..' } },
        },
      },
      snapshots: { 'plugin@1.0.0': { dependencies: { parser: 'link:shims/parser' } } },
    },
    new Map([[pluginURL, plugin]]),
  )
  const shim = '/tmp/project/shims/parser'
  assert.equal(source.readlink('node_modules/parser'), shim)
  const target = local(source.readlink('examples/app/node_modules/plugin'))
  assert.equal(source.readlink(`${target.slice(0, -'plugin'.length)}parser`), shim)
  assert.equal(source.readlink('examples/app/node_modules/root'), '/tmp/project/.')
  assert.equal(
    source.readlink('examples/app/node_modules/.bin/root'),
    '/tmp/project/./dist/cli.mjs',
  )
})

const invalidLink = /Invalid pnpm workspace link/u
const invalidRegistry = /registry tarball/u
const invalidTar = /Unsupported npm tar entry/u
const invalidBin = /Invalid executable/u
const failedHash = /Integrity check failed/u

test('rejects workspace escapes and foreign tarball URLs before downloading', async () => {
  const badLink = {
    lockfileVersion: '9.0',
    importers: { '.': { dependencies: { tool: { version: 'link:../tool' } } } },
  }
  await assert.rejects(install(project(), badLink, new Map()), invalidLink)
  const missing = {
    lockfileVersion: '9.0',
    importers: { '.': { dependencies: { tool: { version: 'link:shims/tool' } } } },
  }
  await assert.rejects(install(project(), missing, new Map()), invalidLink)
  const badURL = {
    ...onePlugin(archive('plugin')),
    packages: {
      'plugin@1.0.0': {
        resolution: { ...resolution(archive('plugin')), tarball: 'https://example.test/other.tgz' },
      },
    },
  }
  await assert.rejects(install(project(), badURL, new Map()), invalidRegistry)
})

function onePlugin(data: Uint8Array) {
  return {
    lockfileVersion: '9.0',
    importers: { '.': { dependencies: { plugin: { version: '1.0.0' } } } },
    packages: { 'plugin@1.0.0': { resolution: resolution(data) } },
    snapshots: { 'plugin@1.0.0': {} },
  }
}

test('reads GNU tar files without interpreting their access time as a ustar path prefix', async () => {
  const source = project()
  const file = entry('package/bin/tool.js', 'script', '0', 'ustar  ')
  const plugin = archive('plugin', 'bin/tool.js', file)
  await install(source, onePlugin(plugin), new Map([[pluginURL, plugin]]))
  const target = local(source.readlink('node_modules/plugin'))
  assert.equal(source.readText(`${target}/bin/tool.js`), 'script')
})

const invalidArchive = /Invalid npm tar archive/u
test('rejects unknown tar signatures and damaged GNU headers even with a matching lockfile', async () => {
  const unknown = archive('plugin', 'bin/tool.js', entry('package/file', 'data', '0', 'ustar x'))
  await assert.rejects(
    install(project(), onePlugin(unknown), new Map([[pluginURL, unknown]])),
    invalidArchive,
  )
  const damaged = entry('package/bin/tool.js', 'script', '0', 'ustar  ')
  damaged[0] = 65
  const corrupt = archive('plugin', 'bin/tool.js', damaged)
  await assert.rejects(
    install(project(), onePlugin(corrupt), new Map([[pluginURL, corrupt]])),
    invalidArchive,
  )
})

test('rejects tampered archives, path traversal and executable escapes, and ignores symlinks', async () => {
  const valid = archive('plugin')
  await assert.rejects(
    install(project(), onePlugin(valid), new Map([[pluginURL, archive('other')]])),
    failedHash,
  )
  const traversal = archive('plugin', 'cli', entry('package/../outside', 'x'))
  await assert.rejects(
    install(project(), onePlugin(traversal), new Map([[pluginURL, traversal]])),
    invalidTar,
  )
  const symlink = archive('plugin', 'cli', entry('package/danger', '', '2'))
  const source = project()
  await install(source, onePlugin(symlink), new Map([[pluginURL, symlink]]))
  const target = local(source.readlink('node_modules/plugin'))
  assert.equal(source.exists(`${target}/package.json`), true)
  assert.equal(source.exists(`${target}/danger`), false)
  const bin = archive('plugin', '../escape')
  await assert.rejects(install(project(), onePlugin(bin), new Map([[pluginURL, bin]])), invalidBin)
})

test('uses the bundled Prisma Wasm engine only for client generation', async () => {
  const source = project()
  const bytes = archive(
    'prisma',
    'build/index.js',
    Buffer.concat([
      entry('package/build/index.js', 'script'),
      entry('package/build/prisma_schema_build_bg.wasm', 'wasm'),
    ]),
  )
  await install(
    source,
    {
      lockfileVersion: '9.0',
      importers: { '.': { dependencies: { prisma: { version: '1.0.0' } } } },
      packages: { 'prisma@1.0.0': { resolution: resolution(bytes) } },
      snapshots: { 'prisma@1.0.0': {} },
    },
    new Map([['https://registry.npmjs.org/prisma/-/prisma-1.0.0.tgz', bytes]]),
  )
  assert.ok(source.readText('node_modules/.bin/prisma').includes('prisma_schema_build_bg.wasm'))
  assert.ok(source.readlink('node_modules/.bin/prisma.cli').endsWith('prisma/build/index.js'))
})

const invalidMultiDoc = /prelude|configDependencies|YAML documents/u

test('unwraps multi-document pnpm v9 lockfiles with packageManagerDependencies prelude', async () => {
  const source = project()
  const plugin = archive('plugin')
  const prelude = {
    lockfileVersion: '9.0',
    importers: {
      '.': {
        configDependencies: {},
        packageManagerDependencies: { pnpm: { specifier: '12.30.1', version: '12.30.1' } },
      },
    },
    packages: { '@pnpm/exe.linux-arm64-musl@12.30.1': { resolution: resolution(plugin) } },
    snapshots: { '@pnpm/exe.linux-arm64-musl@12.30.1': {} },
  }
  const requests = await install(
    source,
    [prelude, onePlugin(plugin)],
    new Map([[pluginURL, plugin]]),
  )
  assert.deepEqual(requests, [pluginURL])
  assert.ok(source.readlink('node_modules/plugin').endsWith('/plugin'))
})

test('rejects invalid multi-document pnpm lockfiles and non-empty configDependencies', async () => {
  const plugin = archive('plugin')
  const main = onePlugin(plugin)
  await assert.rejects(
    install(
      project(),
      [
        {
          lockfileVersion: '9.0',
          importers: { '.': { configDependencies: { hook: { version: '1.0.0' } } } },
        },
        main,
      ],
      new Map(),
    ),
    invalidMultiDoc,
  )
  await assert.rejects(install(project(), [main, main, main], new Map()), invalidMultiDoc)
  await assert.rejects(
    install(
      project(),
      [{ lockfileVersion: '9.0', importers: { '.': { dependencies: {} } } }, main],
      new Map(),
    ),
    invalidMultiDoc,
  )
})
