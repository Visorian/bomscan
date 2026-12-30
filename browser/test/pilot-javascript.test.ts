import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { MemoryFs } from 'unkernel/web'

import { lockedPackages, resolvePackage, rootPackages } from '../pilot/javascript-npm.ts'
import {
  buildJS,
  javascriptPlan,
  loadsPackage,
  missingPackages,
  packageDirectory,
  unresolvedAliases,
} from '../pilot/javascript.ts'
import { sourceInventory } from '../pilot/source-inventory.ts'

function files(contents: Record<string, string>) {
  const encoder = new TextEncoder()
  return new Map(Object.entries(contents).map(([name, text]) => [name, encoder.encode(text)]))
}

test('selects real package exports ahead of conventional names, skipping declarations', () => {
  const project = files({
    'package.json': '{"exports":{".":{"types":"./index.d.ts","import":"./lib/tool.mts"}}}',
    'index.d.ts': '',
    'index.js': '',
    'lib/tool.mts': '',
  })
  assert.deepEqual(javascriptPlan(project, '').entries, ['lib/tool.mts'])
})

test('finds the source of a generated package export before guessing a conventional entry', () => {
  const project = files({
    'package.json': '{"exports":{".":{"types":"./dist/types.d.mts","import":"./dist/plugin.mjs"}}}',
    'src/plugin.ts': '',
    'src/index.ts': '',
  })
  assert.deepEqual(javascriptPlan(project, '').entries, ['src/plugin.ts'])
  project.set('dist/plugin.mjs', new Uint8Array())
  assert.deepEqual(javascriptPlan(project, '').entries, ['dist/plugin.mjs'])
})

test('selects Next routes alongside workspace entries and leaves supporting files for import resolution', () => {
  const project = files({
    'package.json': '{"dependencies":{"next":"16"}}',
    'src/app/[id]/page.tsx': 'export default () => <div/>',
    'src/lib/data.ts': 'export const ok = true',
    'src/lib/data.test.ts': '',
    'src/app/route.d.ts': '',
    'src/app/folder/helpers.ts': '',
    'src/app/__tests__/page.tsx': '',
    'src/__tests__/routes.tsx': '',
    'scripts/dev.js': '',
    'packages/client/package.json': '{"name":"@app/client"}',
    'packages/client/src/index.ts': '',
  })
  const plan = javascriptPlan(project, '')
  assert.deepEqual(plan.entries, ['packages/client/src/index.ts'])
  assert.deepEqual(plan.routes, ['src/app/[id]/page.tsx'])
  assert.deepEqual(javascriptPlan(project, 'src/lib/data.ts').routes, [])
})

const missingEntry = /No JavaScript entry/u
test('compiles a Next pages project with no conventional entry, leaving unrelated projects alone', () => {
  const project = files({
    'package.json': '{"dependencies":{"next":"16"}}',
    'pages/index.jsx': 'export default () => <div/>',
    'components/nav.tsx': '',
    'tests/index.ts': '',
  })
  assert.deepEqual(javascriptPlan(project, '').routes, ['pages/index.jsx'])
  project.delete('package.json')
  assert.throws(() => javascriptPlan(project, ''), missingEntry)
})

test('returns the original lock and its declared scopes as separate downloads', async () => {
  const lock = JSON.stringify({
    packages: {
      'node_modules/prod': { version: '1.0.0' },
      'node_modules/dev': { version: '2.0.0', dev: true },
    },
  })
  const result = sourceInventory(files({ 'package-lock.json': lock }), 'demo', 'abcd')
  assert.ok(result?.sbom)
  assert.equal(await result.artifact.text(), lock)
  assert.equal(result.sbom.name, 'demo.lock.cdx.json')
  const text = await result.sbom.text()
  assert.ok(text.includes('"value":"runtime"'))
  assert.ok(text.includes('"value":"dev"'))
  assert.equal(result.components, 2)
  assert.equal(sourceInventory(files({}), 'demo', 'abcd'), null)
})

test('only externalizes exact local aliases still unresolved after tracing routes', () => {
  const imports = [
    { path: '@/resolved', external: false },
    { path: '@/generated/client', external: true },
    { path: '~/src/runtime', external: true },
    { path: '@/generated/*', external: true },
    { path: '@/../outside', external: true },
    { path: '@scope/package', external: true },
    { path: 'react', external: true },
  ]
  const meta = { outputs: { 'one.js': { imports }, 'two.js': { imports } } }
  assert.deepEqual(unresolvedAliases(meta), ['@/generated/client', '~/src/runtime'])
})

test('links workspace imports to source when package manifests point at missing dist files', () => {
  const project = files({
    'packages/client/package.json': '{"name":"@app/client","main":"dist/index.js"}',
    'packages/client/src/index.ts': 'export const ok = true',
    'packages/server/package.json': '{"name":"server"}',
    'packages/server/main.cjs': 'require("@app/client")',
  })
  const plan = javascriptPlan(project, '')
  assert.ok(plan.aliases.includes('--alias:@app/client=./packages/client/src/index.ts'))
  assert.deepEqual(plan.groups.get('esm'), ['./packages/client/src/index.ts'])
  assert.deepEqual(plan.groups.get('cjs'), ['./packages/server/main.cjs'])
})

test('passes explicitly selected files as paths even when a name resembles a compiler flag', () => {
  const project = files({ '--watch.ts': '', 'src/my tool.ts': '', 'index.ts': '' })
  const plan = javascriptPlan(project, './src/my tool.ts, --watch.ts')
  assert.deepEqual(plan.groups.get('esm'), ['./src/my tool.ts', './--watch.ts'])
})

const log = () => assert.fail('Unexpected attempt to compile.')
const invalidPath = /invalid JavaScript entry|Invalid JavaScript source path/u
test('refuses traversal, compiler switches and output remapping before any download', async () => {
  await assert.rejects(buildJS(files({ '../bad.ts': '' }), '', log), invalidPath)
  await assert.rejects(buildJS(files({ 'main.ts': '' }), '/main.ts', log), invalidPath)
  const flag = '--outfile=bad.js'
  await assert.rejects(buildJS(files({ [flag]: '' }), flag, log), invalidPath)
})

const hash = `${'a'.repeat(86)}==`
const incompatible = /Cannot resolve/u
test('uses matching pnpm versions and their own digest for scoped dependencies', async () => {
  const lock = lockedPackages(
    files({
      'pnpm-lock.yaml': `lockfileVersion: '9.0'
packages:
  '@demo/lib@2.9.0':
    resolution: {integrity: sha512-${hash}}
  '@demo/lib@3.0.0':
    resolution: {integrity: sha512-other}
snapshots:
  '@demo/lib@2.9.0': {}
`,
    }),
  )
  const pin = await resolvePackage(lock, '@demo/lib', '^1.0.0 || 2.x')
  assert.equal(pin.sha512, hash)
  assert.equal(pin.url, 'https://registry.npmjs.org/@demo/lib/-/lib-2.9.0.tgz')
  await assert.rejects(resolvePackage(lock, '@demo/lib', '^4.0.0'), incompatible)
})

test('reads project packages from the second document of a multi-document pnpm lockfile', async () => {
  const lock = lockedPackages(
    files({
      'pnpm-lock.yaml': `---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.30.1
        version: 12.30.1
packages:
  '@pnpm/exe.linux-x64@12.30.1':
    resolution: {integrity: sha512-other}
---
lockfileVersion: '9.0'
packages:
  'vue@3.5.47':
    resolution: {integrity: sha512-${hash}}
snapshots:
  'vue@3.5.47': {}
`,
    }),
  )
  assert.equal(lock.has('@pnpm/exe.linux-x64'), false)
  const pin = await resolvePackage(lock, 'vue', '^3.5.0')
  assert.equal(pin.version, '3.5.47')
  assert.equal(pin.sha512, hash)
})

const missingDigest = /Missing SHA-512/u
test('ignores arbitrary npm resolved URLs and rejects an unverifiable pinned package', async () => {
  const lock = lockedPackages(
    files({
      'package-lock.json': JSON.stringify({
        packages: {
          'node_modules/foo': {
            version: '2.1.0',
            integrity: `sha512-${hash}`,
            resolved: 'https://example.test/other.tgz',
          },
          'node_modules/bar': { version: '1.0.0' },
        },
      }),
    }),
  )
  const pin = await resolvePackage(lock, 'foo', '^2.0.0')
  assert.equal(pin.url, 'https://registry.npmjs.org/foo/-/foo-2.1.0.tgz')
  await assert.rejects(resolvePackage(lock, 'bar', '1'), missingDigest)
})

test('discovers Rollup browser entries with literal replacement defaults and no script execution', () => {
  const project = files({
    'package.json': '{"scripts":{"build:web":"rollup -c config/web.mjs"}}',
    'config/web.mjs': `
      import replace from '@rollup/plugin-replace'
      throw new Error('must never run')
      export default {
        // input: 'ignored.ts',
        input: './web/entry.ts',
        output: { file: 'public/app.js', format: 'iife', name: 'Client' },
        plugins: [replace({
          __HOST__: process.env.SOME_HOST || '',
          __PATH__: process.env.SOME_PATH ?? '/submit',
          delimiters: ['', ''], preventAssignment: true,
        })],
      };
    `,
    'unused.mjs': "export default {input:'ignored.ts',output:{file:'ignored.js',format:'iife'}}",
    'ignored.ts': '',
    'web/entry.ts': '',
  })
  const plan = javascriptPlan(project, '')
  assert.deepEqual(plan.entries, ['web/entry.ts'])
  assert.deepEqual(plan.browser.get('web/entry.ts'), {
    output: 'public/app.js',
    name: 'Client',
    replacements: new Map([
      ['__HOST__', ''],
      ['__PATH__', '/submit'],
    ]),
  })
  assert.equal(plan.groups.size, 0)
  assert.equal(javascriptPlan(project, 'web/entry.ts').browser.size, 0)
})

test('finds a tsup workspace CLI once alongside its conventional library entry', () => {
  const project = files({
    'packages/app/package.json': '{"name":"@app/tool","scripts":{"build":"tsup"}}',
    'packages/app/tsup.config.ts': `
      export default defineConfig({
        entry: { index: 'src/index.ts', cli: 'src/bin.ts' },
        dts: { entry: { index: 'missing.ts' } },
        banner: ({ format }) => (format === 'esm' ? {} : {}),
      })
    `,
    'packages/app/src/index.ts': '',
    'packages/app/src/bin.ts': '',
  })
  assert.deepEqual(javascriptPlan(project, '').entries, [
    'packages/app/src/bin.ts',
    'packages/app/src/index.ts',
  ])
})

test('skips dynamic configs and output traversal with a reason, preserving conventional entries', () => {
  const messages: string[] = []
  const project = files({
    'package.json': '{"scripts":{"a":"rollup --config","b":"tsup"}}',
    'rollup.config.js': "export default {input:'other.ts',output:{file:'../bad.js',format:'iife'}}",
    'tsup.config.ts': "export default defineConfig({entry: ['other.ts' + suffix]})",
    'index.js': '',
    'other.ts': '',
  })
  const plan = javascriptPlan(project, '', (message) => {
    messages.push(message)
  })
  assert.deepEqual(plan.entries, ['index.js'])
  assert.equal(plan.browser.size, 0)
  assert.equal(messages.length, 2)
  assert.ok(messages.some((message) => message.includes('tsup.config.ts')))
})

test('discovers a nonstandard source from a simple build script without evaluating shell expressions', () => {
  const project = files({
    'package.json': JSON.stringify({
      scripts: {
        build: 'esbuild lib/tool.ts --bundle --outfile=out.js',
        dev: 'tsup lib/other.ts && echo hello',
      },
    }),
    'lib/tool.ts': 'export const value = 42',
    'lib/other.ts': 'export const value = 12',
  })
  assert.deepEqual(javascriptPlan(project, '').entries, ['lib/tool.ts'])
})

test('allows prereleases only for their exact base version in the matching comparator set', async () => {
  const versions = ['1.0.0-rc.2', '1.1.0', '1.2.0-beta.0'].map((version) => ({
    version,
    integrity: `sha512-${hash}`,
  }))
  const lock = new Map([['lib', versions]])
  assert.equal((await resolvePackage(lock, 'lib', '^1.0.0-rc.1')).version, '1.1.0')
  assert.equal((await resolvePackage(lock, 'lib', '^1 || >=1.2.0-rc.1')).version, '1.1.0')
  assert.equal((await resolvePackage(lock, 'lib', '>=1.0.0-rc.1 <1.0.0')).version, '1.0.0-rc.2')
})

function missing(issuer: string) {
  return `✘ [ERROR] Could not resolve "dep"\n\n    ${issuer}:1:2:\n`
}

test('isolates workspace dependencies across simultaneous and subsequent bundle requests', () => {
  const project = files({
    'package.json': '{"dependencies":{"dep":"^3"}}',
    'index.js': '',
    'packages/one/package.json': '{"name":"one","dependencies":{"dep":"^1"}}',
    'packages/one/index.ts': '',
    'packages/two/package.json': '{"name":"two","dependencies":{"dep":"^2"}}',
    'packages/two/index.cjs': '',
  })
  const { manifests } = javascriptPlan(project, '')
  const packages = missingPackages(
    missing('packages/one/index.ts') + missing('packages/two/index.cjs'),
    manifests,
    new Set(),
  )
  assert.equal(packages.get('packages/one/node_modules/dep')?.spec, '^1')
  assert.equal(packages.get('packages/two/node_modules/dep')?.spec, '^2')
  const root = missingPackages(
    missing('index.js'),
    manifests,
    new Set(['packages/one/node_modules/dep']),
  )
  assert.equal(root.size, 2)
  assert.equal(root.get('node_modules/dep')?.spec, '^3')
  assert.equal(root.get('packages/two/node_modules/dep')?.spec, '^2')
})

test('resolves workspace subpaths and package self-imports before dist files exist', () => {
  const project = files({
    'package.json':
      '{"name":"tool","exports":{"./internal":{"dev":"./src/internal.ts","default":"./dist/internal.mjs"}}}',
    'src/internal.ts': '',
    'packages/lib/package.json':
      '{"name":"@app/lib","exports":{".":"./dist/index.js","./rpc":"./dist/rpc.js"}}',
    'packages/lib/src/index.ts': '',
    'packages/lib/src/rpc.ts': '',
    'src/index.ts': 'import "@app/lib/rpc"; import "tool/internal"',
  })
  const { aliases } = javascriptPlan(project, 'src/index.ts')
  assert.ok(aliases.includes('--alias:@app/lib=./packages/lib/src'))
  assert.ok(aliases.includes('--alias:tool/internal=./src/internal.ts'))
})

test('permits checked-in dependency fixtures but never as an entry', () => {
  const project = files({
    'src/index.ts': '',
    'node_modules/tool/index.js': '',
    'packages/cli/index.ts': '',
    'packages/other/tests/node_modules/fixture/package.json': '{}',
  })
  assert.deepEqual(javascriptPlan(project, 'packages/cli/index.ts').entries, [
    'packages/cli/index.ts',
  ])
  assert.deepEqual(javascriptPlan(project, '').entries, ['src/index.ts'])
  assert.throws(
    () => javascriptPlan(project, 'packages/other/tests/node_modules/fixture/index.ts'),
    invalidPath,
  )
})

test('resolves a workspace source when its published wrapper needs missing dist files', () => {
  const project = files({
    'src/index.ts': 'import "@app/shared"',
    'packages/shared/package.json':
      '{"name":"@app/shared","main":"index.js","module":"dist/shared.esm.js"}',
    'packages/shared/index.js': 'module.exports = require("./dist/shared.cjs.js")',
    'packages/shared/src/index.ts': '',
  })
  const { aliases } = javascriptPlan(project, 'src/index.ts')
  assert.ok(aliases.includes('--alias:@app/shared=./packages/shared/src/index.ts'))
})

test('collects only guarded imports that survive bundling and resolve from their issuer', async () => {
  const project = files({
    'package.json': '{"dependencies":{"decoder":"1","unused":"1"}}',
    'package-lock.json': JSON.stringify({
      packages: {
        'node_modules/decoder': { version: '1.0.0', integrity: `sha512-${hash}` },
        'node_modules/other/node_modules/decoder': {
          version: '1.9.0',
          integrity: `sha512-${hash}`,
        },
        'node_modules/unrelated': { version: '5.0.0', integrity: `sha512-${hash}` },
        'node_modules/unused': { version: '1.0.0', integrity: `sha512-${hash}` },
      },
    }),
    'index.ts': '',
  })
  const { manifests } = javascriptPlan(project, 'index.ts')
  const selectedLock = lockedPackages(project)
  const ordinary = await resolvePackage(selectedLock, 'decoder', '1')
  assert.equal(ordinary.version, '1.0.0')
  const imports = ['decoder/format', 'unrelated', 'node:fs'].map((path) => ({
    path,
    external: true,
  }))
  const meta = {
    inputs: { 'index.ts': { imports: [...imports, { path: 'unused', external: true }] } },
    outputs: { 'index.mjs': { imports } },
  }
  const packages = missingPackages('', manifests, new Set(), {
    meta,
    locked: lockedPackages(project),
    contexts: new Map(),
  })
  assert.deepEqual([...packages.keys()], ['node_modules/decoder'])
  assert.equal(packages.get('node_modules/decoder')?.spec, '1.0.0')
})

test('links an optional peer from the issuing pnpm snapshot without guessing another context', async () => {
  const project = files({
    'pnpm-lock.yaml': `lockfileVersion: '9.0'
importers:
  packages/a:
    dependencies:
      debug:
        specifier: ^1
        version: 1.0.0(color@1.2.0)
  packages/b:
    dependencies:
      debug:
        specifier: ^1
        version: 1.0.0(color@2.0.0)
packages:
  debug@1.0.0:
    resolution: {integrity: sha512-${hash}}
  color@1.2.0:
    resolution: {integrity: sha512-${hash}}
  color@2.0.0:
    resolution: {integrity: sha512-${hash}}
snapshots:
  color@1.2.0: {}
  color@2.0.0: {}
  debug@1.0.0(color@1.2.0):
    optionalDependencies:
      color: 1.2.0
  debug@1.0.0(color@2.0.0):
    optionalDependencies:
      color: 2.0.0
`,
  })
  const locked = lockedPackages(project)
  const contexts = new Map<string, string>()
  const stores = new Map<string, string>()
  const manifests = new Map<string, Map<string, unknown>>()
  const imports = [{ path: 'color', external: true }]
  const inputs = new Map<string, unknown>()
  const pins = await Promise.all(
    ['packages/a', 'packages/b'].map(
      async (dir) => await resolvePackage(locked, 'debug', '^1', dir),
    ),
  )
  for (const pin of pins) {
    const base = packageDirectory('debug', pin, stores, contexts)
    manifests.set(base, new Map([['peerDependenciesMeta', { color: { optional: true } }]]))
    inputs.set(`${base}index.js`, { imports })
  }
  const meta = { inputs: Object.fromEntries(inputs), outputs: { 'out.js': { imports } } }
  const packages = missingPackages('', manifests, new Set(), { meta, locked, contexts })
  assert.deepEqual(
    [...packages.values()].map((item) => item.spec),
    ['1.2.0', '2.0.0'],
  )
  assert.equal(
    missingPackages('', manifests, new Set(), { meta, locked, contexts: new Map() }).size,
    0,
  )
})

test('keeps usable package exports and non-wrapper JavaScript entries', () => {
  const project = files({
    'package.json': JSON.stringify({
      name: 'tool',
      exports: {
        './internal': { dev: './src/internal.ts', default: './dist/internal.js' },
        './native': {
          node: './lib/node.js',
          dev: './src/internal.ts',
          default: './dist/native.js',
        },
      },
    }),
    'lib/node.js': '',
    'src/index.ts': '',
    'src/internal.ts': '',
    'dist/internal.js': '',
    'packages/lib/package.json': '{"name":"lib","main":"index.js"}',
    'packages/lib/index.js':
      '// require("./dist/release.js")\nmodule.exports = require("production")',
    'packages/lib/src/index.ts': '',
  })
  assert.deepEqual(javascriptPlan(project, 'src/index.ts').aliases, [
    '--alias:lib=./packages/lib/index.js',
  ])
})

const missingBunPin = /Missing Bun registry pin/u

test('resolves guarded imports from Bun registry pins in the issuing package', async () => {
  const project = files({
    'package.json': '{"peerDependencies":{"decoder":">=1","unused":"*"}}',
    'bun.lock': `{
      "lockfileVersion": 1,
      "workspaces": {"packages/app":{"name":"@org/parent"}},
      "packages": {
        "foreign": ["foreign@2.0.0", "https://example.invalid/foreign.tgz", {}, "sha512-${hash}"],
        "decoder": ["decoder@1.2.0", "", {}, "sha512-${hash}"],
        "@org/parent": ["@org/parent@1.2.0", "", {"dependencies":{"decoder":"*"}}, "sha512-${hash}"],
        "@org/parent/decoder": ["decoder@1.8.0", "", {}, "sha512-${hash}"],
        "other/decoder": ["decoder@1.9.0", "", {}, "sha512-${hash}"],
        "unused": ["unused@1.0.0", "", {}, "sha512-${hash}"],
      },
    }`,
    'index.ts': '',
  })
  const locked = lockedPackages(project)
  const { manifests } = javascriptPlan(project, 'index.ts')
  const imports = [{ path: 'decoder/read', external: true }]
  const meta = {
    inputs: { 'index.ts': { imports: [...imports, { path: 'unused', external: true }] } },
    outputs: { 'index.mjs': { imports } },
  }
  const packages = missingPackages('', manifests, new Set(), { meta, locked, contexts: new Map() })
  assert.deepEqual([...packages.keys()], ['node_modules/decoder'])
  assert.equal(packages.get('node_modules/decoder')?.pin?.version, '1.2.0')
  const nested = await resolvePackage(locked, 'decoder', '^1', '', '@org/parent')
  assert.equal(nested.version, '1.8.0')
  assert.deepEqual(await resolvePackage(locked, 'decoder', '^1', 'packages/app'), nested)
  await assert.rejects(resolvePackage(locked, 'foreign', '*'), missingBunPin)
  await assert.rejects(resolvePackage(locked, 'unused', '*', '', '@org/parent'), missingBunPin)
})

test('only bundles guarded Bun dependencies available on the Linux arm64 guest', () => {
  const constraints = {
    watcher: { os: 'darwin' },
    desktop: { cpu: ['x64', 'ia32'] },
    excluded: { os: ['!linux'] },
    supported: { os: ['linux', 'darwin'], cpu: 'arm64' },
    portable: { cpu: ['!x64'] },
  }
  const names = Object.keys(constraints)
  const project = files({
    'package.json': JSON.stringify({
      optionalDependencies: Object.fromEntries(names.map((name) => [name, '*'])),
    }),
    'bun.lock': JSON.stringify({
      packages: Object.fromEntries(
        Object.entries(constraints).map(([name, platform]) => [
          name,
          [`${name}@1.0.0`, '', platform, `sha512-${hash}`],
        ]),
      ),
    }),
    'index.ts': '',
  })
  const { manifests } = javascriptPlan(project, 'index.ts')
  const imports = names.map((path) => ({ path, external: true }))
  const meta = { inputs: { 'index.ts': { imports } }, outputs: { 'index.mjs': { imports } } }
  const packages = missingPackages('', manifests, new Set(), {
    meta,
    locked: lockedPackages(project),
    contexts: new Map(),
  })
  assert.deepEqual([...packages.keys()], ['node_modules/supported', 'node_modules/portable'])
})

test('follows guarded imports without a lockfile only where a production install links them', () => {
  const project = files({
    'package.json': JSON.stringify({
      optionalDependencies: { native: '^1' },
      devDependencies: { linter: '*', tool: '*' },
      peerDependenciesMeta: { color: { optional: true }, tool: { optional: true } },
    }),
    'index.js': '',
  })
  const { manifests } = javascriptPlan(project, 'index.js')
  const store = '../../node_modules/.bun/debug@4.0.0/node_modules/debug/'
  // A published manifest keeps development dependencies that nobody installs.
  const peer = {
    peerDependenciesMeta: { color: { optional: true } },
    devDependencies: { color: '*' },
  }
  manifests.set(store, new Map(Object.entries(peer)))
  const imports = ['native', 'color', 'linter', 'tool', 'undeclared', 'fs'].map((path) => ({
    path,
    external: true,
  }))
  const meta = {
    inputs: { 'index.js': { imports }, [`${store}node.js`]: { imports } },
    outputs: { 'index.cjs': { imports } },
  }
  const paths = () => [
    ...missingPackages('', manifests, new Set(), {
      meta,
      locked: lockedPackages(project),
      contexts: new Map(),
    }).keys(),
  ]
  assert.deepEqual(paths(), [
    'node_modules/native',
    'node_modules/color',
    `${store}node_modules/color`,
  ])
  // The lockfile has the real selection, even if it cannot be read here.
  project.set('bun.lockb', new Uint8Array())
  assert.deepEqual(paths(), [])
})

const unprovided = /No dependency of the project installs it/u
const wrongPlatform = /runs in the build guest/u
const needsLock = /need a lockfile/u
test('selects the version that the first request puts in the root node_modules', async () => {
  const published: Record<string, Record<string, Record<string, unknown>>> = {
    alpha: { '1.0.0': { dependencies: { nested: '1' } } },
    beta: {
      '1.0.0': {
        dependencies: { color: '^5.0.0' },
        peerDependencies: { color: '^6.0.0', host: '1' },
        peerDependenciesMeta: { ghost: { optional: true } },
      },
    },
    color: { '5.4.0': {}, '6.0.0': {}, '7.2.0': {} },
    gamma: { '1.0.0': { dependencies: { color: '^7.0.0' } } },
    host: { '1.0.0': {} },
    mac: { '1.0.0': { os: ['darwin'] } },
    nested: { '1.0.0': { dependencies: { color: '^6.0.0', mac: '1' } } },
  }
  const original = globalThis.fetch
  globalThis.fetch = async (input) => {
    assert.ok(typeof input === 'string')
    const name = input.slice('https://registry.npmjs.org/'.length)
    const versions: Record<string, unknown> = {}
    for (const [version, manifest] of Object.entries(published[name] ?? {})) {
      versions[version] = { version, dist: { integrity: `sha512-${hash}` }, ...manifest }
    }
    return await Promise.resolve(Response.json({ versions }))
  }
  try {
    const root = { dependencies: { alpha: '1' }, devDependencies: { gamma: '1', beta: '1' } }
    const find = rootPackages(new Map(Object.entries(root)))
    // Development siblings come first, by name. The nested and newer requests come later.
    const [color, host] = await Promise.all([find('color'), find('host')])
    assert.equal(color.version, '5.4.0')
    assert.equal(host.version, '1.0.0')
    await assert.rejects(find('mac'), wrongPlatform)
    await assert.rejects(find('ghost'), unprovided)
    const overridden = rootPackages(new Map(Object.entries({ ...root, overrides: { color: '6' } })))
    await assert.rejects(overridden('color'), needsLock)
  } finally {
    globalThis.fetch = original
  }
})

test('the peer walk validates dependency and alias names before reading npm metadata', async () => {
  const original = globalThis.fetch
  const requests: string[] = []
  globalThis.fetch = async (input) => {
    requests.push(input instanceof Request ? input.url : input.toString())
    return await Promise.resolve(Response.json({ versions: {} }))
  }
  try {
    for (const dependencies of [{ 'not a name': '1' }, { alias: 'npm:bad alias@1' }]) {
      const find = rootPackages(new Map([['dependencies', dependencies]]))
      // oxlint-disable-next-line no-await-in-loop -- exercise each walk separately.
      await assert.rejects(find('peer'))
    }
    assert.deepEqual(requests, [])
  } finally {
    globalThis.fetch = original
  }
})

test('looks up an optional peer early only if a script loads it', () => {
  const published = new MemoryFs()
  published.writeFile('debug/src/node.js', "try { require('color') } catch {}")
  published.writeFile('debug/README.md', "require('host')")
  published.writeFile('debug/types.d.ts', "export type Host = typeof import('host')")
  assert.equal(loadsPackage(published, 'debug', 'color'), true)
  assert.equal(loadsPackage(published, 'debug', 'host'), false)
})

const unavailablePeer = /registry returned 503 for tool/u
test('a failed peer walk cannot turn the next lookup into a missing dependency', async () => {
  const saved = globalThis.fetch
  let calls = 0
  globalThis.fetch = async () => {
    calls += 1
    return new Response(null, { status: 503 })
  }
  try {
    const find = rootPackages(new Map([['dependencies', { tool: '1' }]]))
    await assert.rejects(find('peer'), unavailablePeer)
    await assert.rejects(find('another'), unavailablePeer)
    assert.equal(calls, 1)
  } finally {
    globalThis.fetch = saved
  }
})
