import { createKernel, fetchRoutes } from 'unkernel/web'

import { array, fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { registryPin, packageAt, requirement } from './javascript-npm.ts'
import type { Manifest, PackagePin } from './javascript-npm.ts'
import { nextRoutes } from './javascript.ts'
import { pnpmLockDocument } from './pnpm-lock.ts'
import { archives, readPnpmLock, setup } from './project-script.ts'
import { runnerImports } from './runner-imports.ts'
import { guestRegistry, runnerRegistry } from './runner-registry.ts'

function target(pkg: Manifest) {
  for (const [field, platform] of [
    ['os', 'linux'],
    ['cpu', 'x64'],
    ['libc', 'musl'],
  ] as const) {
    const value = pkg.get(field)
    if (value !== undefined) {
      const choices = typeof value === 'string' ? [value] : array(value).map((part) => string(part))
      if (
        choices.includes(`!${platform}`) ||
        (!choices.includes(platform) &&
          !choices.includes('any') &&
          choices.some((item) => !item.startsWith('!')))
      ) {
        return false
      }
    }
  }
  return true
}

// Preserve full pnpm snapshot IDs (including peer contexts). Only pnpm
// chooses paths in the virtual store. The trace workspace has no other
// importers, project hooks or user-specified download locations.
export function traceWorkspace(
  lock: unknown,
  spec: string,
  external = new Map<string, { specifier: string; version: string }>(),
  webpack = false,
): {
  lock: string
  manifest: string
  workspace: string
  pins: PackagePin[]
  compiler: PackagePin | undefined
} {
  const data = pnpmLockDocument(lock)
  if (data.get('lockfileVersion') !== '9.0' || data.has('patchedDependencies')) {
    throw new Error('Expected pnpm lockfile v9 without patched dependencies.')
  }
  const root = fields(fields(data.get('importers')).get('.'))
  const next = fields(fields(root.get('dependencies')).get('next'))
  if (next.get('specifier') !== spec) {
    throw new Error('The Next.js lock and project manifest disagree.')
  }
  const version = string(next.get('version'))
  const context = version.indexOf('(')
  const release = context === -1 ? version : version.slice(0, context)
  const records = fields(data.get('packages'))
  const snapshots = fields(data.get('snapshots'))
  const packages = new Map<string, unknown>()
  const closure = new Map<string, unknown>()
  const pins: PackagePin[] = []
  let compiler: PackagePin | undefined
  const requests = Array.from(
    external,
    ([name, { specifier, version: id }]) => [name, { specifier, version: id }] as const,
  )
  const dependencies = new Map([...requests, ['next', { specifier: spec, version }] as const])
  const direct = fields(root.get('dependencies'))
  for (const name of ['react', 'react-dom']) {
    const peer = optional(direct.get(name), fields)
    if (peer) {
      dependencies.set(name, {
        specifier: string(peer.get('specifier')),
        version: string(peer.get('version')),
      })
    }
  }
  const queue = new Set(Array.from(dependencies, ([name, entry]) => `${name}@${entry.version}`))
  for (const key of queue) {
    if (queue.size > 512) {
      throw new Error('Too many Next.js trace dependencies.')
    }
    const snapshot = new Map(fields(snapshots.get(key)))
    const peers = key.indexOf('(')
    const id = peers === -1 ? key : key.slice(0, peers)
    const pkg = fields(records.get(id))
    // Optional peers provide context for the store ID. Do not expand
    // unrelated optional build tools in this server-only workspace.
    const peerMeta = optional(pkg.get('peerDependenciesMeta'), fields)
    for (const section of ['dependencies', 'optionalDependencies']) {
      const edges = new Map(optional(snapshot.get(section), fields))
      for (const [name, value] of edges) {
        // Static Webpack tracing does not execute Next's native compiler.
        // Keep optional runtime peers of the imported page packages.
        if (
          webpack &&
          id === `next@${release}` &&
          section === 'optionalDependencies' &&
          name.startsWith('@next/swc-')
        ) {
          edges.delete(name)
          continue
        }
        if (
          (!webpack || id === `next@${release}`) &&
          section === 'optionalDependencies' &&
          optional(peerMeta?.get(name), fields)?.get('optional') === true &&
          !dependencies.has(name)
        ) {
          edges.delete(name)
          continue
        }
        const ref = string(value)
        const child = `${name}@${ref}`
        queue.add(snapshots.has(child) ? child : ref)
      }
      if (snapshot.has(section)) {
        snapshot.set(section, Object.fromEntries(edges))
      }
    }
    closure.set(key, Object.fromEntries(snapshot))
    if (!packages.has(id)) {
      const resolution = fields(pkg.get('resolution'))
      const at = id.lastIndexOf('@')
      const integrity = string(resolution.get('integrity'))
      const pin = registryPin(id.slice(0, at), id.slice(at + 1), integrity)
      if (resolution.has('tarball') && resolution.get('tarball') !== pin.url) {
        throw new Error('Expected a public npm registry tarball.')
      }
      if (id.slice(0, at) === '@next/swc-linux-arm64-musl' && pin.version === release) {
        compiler = pin
      }
      if (target(pkg)) {
        pins.push(pin)
      }
      packages.set(id, { ...Object.fromEntries(pkg), resolution: { integrity } })
    }
  }
  return {
    lock: JSON.stringify({
      lockfileVersion: data.get('lockfileVersion'),
      settings: data.get('settings'),
      overrides: data.get('overrides'),
      importers: { '.': { dependencies: Object.fromEntries(dependencies) } },
      packages: Object.fromEntries(packages),
      snapshots: Object.fromEntries(closure),
    }),
    manifest: JSON.stringify({
      dependencies: Object.fromEntries(
        Array.from(dependencies, ([name, resolution]) => [name, resolution.specifier]),
      ),
    }),
    workspace: JSON.stringify({ overrides: data.get('overrides') }),
    pins,
    compiler,
  }
}

// Compile only the framework in an isolated workspace. Turbopack emits
// its real production server trace and copies the standalone output.
// The ARM64 compiler lives outside the projected Linux x64 package tree.
const traceServer = `
const dir = process.cwd()
const { PHASE_PRODUCTION_BUILD } = require('next/constants')
const config = await require('next/dist/server/config').default(PHASE_PRODUCTION_BUILD, dir, {
  customConfig: { output: 'standalone', experimental: { cpus: 1, turbopackFileSystemCacheForBuild: false } },
})
process.env.__NEXT_PRIVATE_STANDALONE_CONFIG = JSON.stringify(config)
process.argv = [process.execPath, require.resolve('next/dist/bin/next'), 'build', '--turbo', '--experimental-build-mode', 'compile']
require('next/dist/bin/next')
`

// Use Next's production server entrypoints and its own optimized import
// list. Bun scans real installed files without running application modules.
const traceWebpack = String.raw`
const fs = require('node:fs')
const path = require('node:path')
const next = require('next/dist/server/config')
const cwd = process.cwd()
const store = cwd + '/node_modules/.pnpm/'
const config = await next.default(require('next/constants').PHASE_PRODUCTION_BUILD, cwd, {
  customConfig: { output: 'standalone' }
})
const compiled = [...require('next/dist/lib/default-transpiled-packages.json'), ...config.experimental.optimizePackageImports]
const external = await Bun.file('/archives/external').json()
const entries = external.filter(name => !compiled.some(pkg => name === pkg || name.startsWith(pkg + '/')))
const paths = new Set()
function add(file) {
  if (file.startsWith(store) && !file.includes('/next/dist/compiled/webpack/') &&
      !file.endsWith('.development.js') && !file.includes('/next/dist/lib/upgrade/') &&
      !file.includes('/next/dist/pages/') && !file.includes('/next/dist/server/lib/route-resolver')) {
    paths.add(file)
  }
}
function resolve(spec, from) {
  try {
    const file = Bun.resolveSync(spec, from)
    add(file)
    if (file.startsWith('node:') || spec.startsWith('.') || spec.startsWith('/') || spec.includes(':')) return
    const parent = from === cwd ? cwd : from.slice(0, from.lastIndexOf('/node_modules/'))
    const root = path.join(parent, 'node_modules', spec)
    // Bun aliases some package imports to builtins. Read the actual installed package instead.
    if (!file.startsWith('/')) add(fs.realpathSync(root + '/package.json'))
    // Next's file tracer also follows the legacy entry when a package has
    // conditional exports. Resolve the physical path to bypass exports.
    if (/^(?:@[^/]+\/)?[^/]+$/.test(spec)) {
      const legacy = require.resolve(root)
      if (legacy.startsWith('/')) add(fs.realpathSync(legacy))
    }
  } catch {} // Optional imports can be missing on the selected platform.
}
for (const spec of [...entries, 'next/dist/server/lib/start-server', 'next/dist/server/next',
  'next/dist/server/require-hook', 'next/dist/server/next-server',
  'next/dist/compiled/jest-worker/processChild', 'next/dist/compiled/jest-worker/threadChild']) {
  resolve(spec, cwd)
}
const results = { 'package.json': fs.readFileSync('package.json', 'base64') }
const assets = new Set()
const parser = new Bun.Transpiler({ loader: 'js', target: 'node' })
for (const file of paths) {
  if (paths.size > 20000) throw new Error('Too many files in the Webpack trace.')
  let dir = path.dirname(file)
  while (dir.startsWith(store)) {
    const manifest = path.relative(cwd, dir + '/package.json')
    if (manifest in results) break
    if (fs.lstatSync(manifest, { throwIfNoEntry: false })?.isFile()) {
      results[manifest] = fs.readFileSync(manifest, 'base64')
    }
    dir = path.dirname(dir)
  }
  if (!/\.[cm]?js$/.test(file)) continue
  try {
    const text = fs.readFileSync(file, 'utf8')
    if (/\.exe['"]/i.test(text) && text.includes('__dirname')) assets.add(file)
    for (const { path: spec } of parser.scanImports(text)) resolve(spec, path.dirname(file))
    // Webpack resolves loaders and polyfills by literal path.
    for (const match of text.matchAll(/\brequire\.resolve\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      resolve(match[1], path.dirname(file))
    }
  } catch {} // Unparseable files have no statically traceable imports.
}
if (assets.size > 0) {
  // Resolve package assets from real imports with Next's file tracer.
  // Limit analysis to these source files, already reached by the JS pass.
  const nft = require('next/dist/compiled/@vercel/nft')
  const { fileList } = await nft.nodeFileTrace([...assets], {
    base: cwd, processCwd: cwd, mixedModules: true,
    ignore: item => /\.[cm]?js$/.test(item) && !assets.has(path.resolve(cwd, item))
  })
  for (const file of fileList) {
    if (!file.startsWith('node_modules/.pnpm/') || !/\.exe$/i.test(file)) continue
    const stat = fs.lstatSync(file)
    if (stat.isFile() && stat.size <= 1024 * 1024 && fs.realpathSync(file) === path.join(cwd, file)) {
      results[file] = fs.readFileSync(file, 'base64')
    }
  }
}
console.log(JSON.stringify(results))
`

const traceImports = `
const dir = process.cwd()
const fs = require('node:fs')
const nft = require('next/dist/compiled/@vercel/nft')
const external = await Bun.file('/archives/external').json()
const paths = []
for (const name of external) {
  try { paths.push(require.resolve(name)) } catch {}
}
if (!paths.length) throw new Error('No external entrypoints could be resolved.')
const { fileList } = await nft.nodeFileTrace(paths, {
  base: dir, processCwd: dir, mixedModules: true, moduleSyncCatchall: true,
})
const results = {}
for (const item of fileList) {
  if (item.startsWith('node_modules/.pnpm/') && item.endsWith('/package.json') && fs.lstatSync(item).isFile()) {
    results[item] = fs.readFileSync(item, 'base64')
  }
}
console.log(JSON.stringify(results))
`
const readManifests = `
const fs = require('node:fs')
const results = {}
function gather(dir) {
  for (const entry of fs.readdirSync(dir || '.', {withFileTypes:true})) {
    const path = dir + entry.name
    if (entry.isDirectory()) gather(path + '/')
    if (entry.isFile() && entry.name === 'package.json') results[path] = fs.readFileSync(path,'base64')
  }
}
gather('')
console.log(JSON.stringify(results))
`

// Executables must belong to a real installed package in this trace.
const portableExecutable =
  /^(node_modules\/\.pnpm\/[^/]+\/node_modules\/(?:@[^/]+\/)?[^/]+)\/.+\.exe$/iu
const webpackScript = /^next\s+build\s+--webpack\s*$/u
const invalidPath = /[\\\p{Cc}]/u
const mib = 1024 ** 2

export function tracedManifests(result: string, imports?: string): Map<string, Uint8Array> {
  const manifests = new Map(fields(parse(result)))
  if (imports !== undefined) {
    for (const [path, content] of fields(parse(imports))) {
      if (!path.startsWith('node_modules/.pnpm/')) {
        throw new Error('Invalid external package path.')
      }
      manifests.set(path, content)
    }
  }
  if (!manifests.has('package.json') || manifests.size < 2 || manifests.size > 2000) {
    throw new Error('Missing or excessive Next.js trace output.')
  }
  const output = new Map<string, Uint8Array>()
  for (const [path, content] of manifests) {
    const asset = portableExecutable.exec(path)?.[1]
    if (
      (path !== 'package.json' &&
        path !== '.next/package.json' &&
        (!path.startsWith('node_modules/.pnpm/') ||
          (!path.endsWith('/package.json') && asset === undefined))) ||
      invalidPath.test(path) ||
      path.split('/').some((part) => part === '' || part === '.' || part === '..')
    ) {
      throw new Error('Invalid standalone package path.')
    }
    const bytes = Uint8Array.from(atob(string(content)), (c) => c.codePointAt(0) ?? 0)
    if (
      asset !== undefined &&
      (!manifests.has(`${asset}/package.json`) ||
        bytes.length > mib ||
        bytes[0] !== 0x4d ||
        bytes[1] !== 0x5a)
    ) {
      throw new Error('Invalid standalone executable.')
    }
    output.set(path, bytes)
  }
  return output
}

type Log = (message: string) => void

async function loadTracePackages(pins: PackagePin[], signal: AbortSignal, log: Log) {
  const packages = new Map<string, Uint8Array<ArrayBuffer>>()
  const queue = pins.values()
  let total = 0
  async function load() {
    for (const pin of queue) {
      signal.throwIfAborted()
      // oxlint-disable-next-line no-await-in-loop -- limit the tab's downloads.
      const bytes = await download(pin, undefined, signal)
      total += bytes.length
      if (bytes.length > 64 * mib || total > 192 * mib) {
        throw new Error('Next.js trace inputs exceed 64 MiB per file or 192 MiB total.')
      }
      packages.set(new URL(pin.url).pathname, bytes)
      if (packages.size % 25 === 0 || packages.size === pins.length) {
        log(
          `Verified ${String(packages.size)} of ${String(pins.length)} locked packages for the server trace`,
        )
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(8, pins.length) }, load))
  return packages
}

export async function runnerNext(
  files: ReadonlyMap<string, Uint8Array>,
  tool: Uint8Array,
  log: Log,
  signal: AbortSignal,
): Promise<Map<string, Uint8Array>> {
  const manifest = files.get('package.json')
  const lock = files.get('pnpm-lock.yaml')
  const root = packageAt(files, 'package.json')
  const spec = requirement(root, 'next')
  const script = optional(root.get('scripts'), fields)?.get('build')
  const webpack =
    typeof script === 'string' &&
    webpackScript.test(script) &&
    nextRoutes(files).every((path) => path.startsWith('pages/') || path.startsWith('src/pages/'))
  if (!manifest || !lock || spec === null) {
    throw new Error('Missing locked Next.js dependency.')
  }
  log('Preparing the Next.js server trace in a separate guest')
  const inputs = await archives(new Map(), log, signal)
  signal.throwIfAborted()
  inputs.writeFile('pnpm', tool)
  inputs.writeFile('pnpm-lock.yaml', lock)
  inputs.writeFile('project', manifest)
  const metadata = runnerRegistry(log)
  let registry: Map<string, Uint8Array<ArrayBuffer>> | undefined
  async function serve(request: Request) {
    const url = new URL(request.url)
    if (
      !registry ||
      request.method !== 'GET' ||
      url.origin !== guestRegistry ||
      url.search ||
      url.hash
    ) {
      return new Response(null, { status: 403 })
    }
    const bytes = registry.get(url.pathname)
    if (bytes) {
      registry.delete(url.pathname)
      return new Response(bytes)
    }
    if (url.pathname.endsWith('.tgz')) {
      return new Response(null, { status: 404 })
    }
    return await metadata(
      new Request(request, { signal: AbortSignal.any([request.signal, signal]) }),
    )
  }
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    net: fetchRoutes(undefined, { 'npm.invalid': serve }),
    memoryMiB: 3072,
    mounts: { '/archives': { fs: inputs, readOnly: true } },
  })
  const cwd = '/tmp/builder'
  const env = {
    HOME: '/tmp',
    PATH: '/bin:/usr/bin',
    CI: 'true',
    NEXT_TELEMETRY_DISABLED: '1',
    RAYON_NUM_THREADS: '1',
    UV_THREADPOOL_SIZE: '1',
    TOKIO_WORKER_THREADS: '1',
    NEXT_TEST_NATIVE_DIR: '/tmp/compiler',
    NO_COLOR: '1',
    NODE_ENV: 'production',
    PNPM_CONFIG_PM_ON_FAIL: 'ignore',
    BUN_JSC_useJIT: 'false',
    BUN_INSTALL_AUTO: 'disable',
    BUN_DISABLE_CRASH_REPORTING: '1',
  }
  async function run(cmd: string, args: string[], dir = cwd) {
    signal.throwIfAborted()
    const result = await vm.exec(cmd, args, { cwd: dir, env, signal, maxBuffer: 8 * mib })
    if (result.exitCode !== 0) {
      throw new Error(`Next.js trace failed. ${(result.stdout + result.stderr).slice(-600)}`)
    }
    return result.stdout
  }
  try {
    await run(
      'sh',
      [
        '-ec',
        `${setup}
tar -xzf /archives/pnpm -C /tmp package/pnpm
ln -s /tmp/package/pnpm /bin/pnpm
mkdir -p /tmp/builder/app /tmp/compiler`,
      ],
      '/tmp',
    )
    const original = await readPnpmLock(vm, '/archives', signal)
    const external = await runnerImports(files, original, signal, webpack)
    log(
      `Tracing ${String(external.size)} external imports from the route graph: ${Array.from(external.keys()).join(', ')}`,
    )
    inputs.writeFile(
      'external',
      JSON.stringify([...external.values()].flatMap((entry) => entry.paths)),
    )
    const project = traceWorkspace(original, spec, external, webpack)
    if (!webpack) {
      if (!project.compiler) {
        throw new Error('No matching locked Turbopack guest tool.')
      }
      inputs.writeFile('swc', await download(project.compiler, undefined, signal))
    }
    inputs.writeFile('package.json', project.manifest)
    inputs.writeFile('pnpm-workspace.yaml', project.workspace)
    inputs.writeFile('staged', project.lock)
    await run('sh', [
      '-ec',
      'cp /archives/package.json /archives/pnpm-workspace.yaml .; cp /archives/staged pnpm-lock.yaml',
    ])
    registry = await loadTracePackages(project.pins, signal, log)
    log('Installing locked Next.js packages with pnpm for Linux x64 musl')
    await run('/bin/pnpm', [
      'install',
      '--frozen-lockfile',
      '--ignore-scripts',
      '--os=linux',
      '--cpu=x64',
      '--libc=musl',
      `--registry=${guestRegistry}`,
      '--config.fetch-retries=1',
      '--config.fetch-timeout=120000',
    ])
    registry = undefined
    await run('cp', ['/archives/project', 'package.json'])
    if (webpack) {
      log('Tracing Webpack server and page imports without compiling the application.')
      return tracedManifests(await run('/bin/bun', ['-e', traceWebpack]))
    }
    await run('tar', ['-xzf', '/archives/swc', '-C', '/tmp/compiler', '--strip-components=1'])
    log('Running the framework-only Turbopack build without project routes or configuration.')
    await run('/bin/bun', ['-e', traceServer])
    const manifests = await run('/bin/bun', ['-e', readManifests], `${cwd}/.next/standalone`)
    if (external.size > 0) {
      try {
        log('Tracing external package imports with Next.js')
        return tracedManifests(manifests, await run('/bin/bun', ['-e', traceImports]))
      } catch (error) {
        log(
          `External imports unavailable. ${error instanceof Error ? error.message : String(error)}`,
        )
      }
    }
    return tracedManifests(manifests)
  } finally {
    await vm.stop()
  }
}
