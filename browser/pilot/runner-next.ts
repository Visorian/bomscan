import { createKernel, fetchRoutes, MemoryFs } from 'unkernel/web'

import { array, fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { registryPin, packageAt, requirement } from './javascript-npm.ts'
import type { Manifest, PackagePin } from './javascript-npm.ts'
import { nextRoutes } from './javascript.ts'
import type { BuildLog } from './messages.ts'
import { unpackPackage } from './npm-archive.ts'
import { pnpmLockDocument } from './pnpm-lock.ts'
import { buildTools, readPnpmLock, setup } from './project-script.ts'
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
        // Server file tracing does not execute Next's native compiler.
        // Keep optional runtime peers of the imported page packages.
        if (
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
  }
}

// Use Next's production server entrypoints and its own optimized import
// list. Bun scans real installed files without running application modules.
const traceServer = String.raw`
const fs = require('node:fs')
const path = require('node:path')
const next = require('next/dist/server/config')
const cwd = process.cwd()
const store = cwd + '/node_modules/.pnpm/'
const config = await next.default(require('next/constants').PHASE_PRODUCTION_BUILD, cwd, {
  customConfig: { output: 'standalone' }
})
const compiled = [...require('next/dist/lib/default-transpiled-packages.json'), ...config.experimental.optimizePackageImports]
const webpack = await Bun.file('/archives/webpack').exists()
const external = webpack ? await Bun.file('/archives/webpack').json() : []
const entries = external.filter(name => !compiled.some(pkg => name === pkg || name.startsWith(pkg + '/')))
const paths = new Set()
// The static parser sees both branches of development-only imports. A
// production server has no dev bundler, client hot reloader or browser targets.
const development = /\/next\/dist\/(?:(?:server|client)\/dev\/|next-devtools\/|server\/lib\/router-utils\/setup-dev-bundler\.|build\/get-supported-browsers\.)/
function add(file) {
  if (!webpack && (development.test(file) || file.endsWith('.dev.js'))) return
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
// Webpack standalone output explicitly includes the worker entrypoints.
if (webpack) entries.push('next/dist/compiled/jest-worker/processChild', 'next/dist/compiled/jest-worker/threadChild')
for (const spec of [...entries, 'next/dist/server/lib/start-server', 'next/dist/server/next',
  'next/dist/server/require-hook', 'next/dist/server/next-server']) {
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

// pnpm may succeed even when a requested optional archive failed. Keep the
// error until a verified retry succeeds. Unrequested platform pins are fine.
export function traceRegistry(
  pins: readonly PackagePin[],
  log: BuildLog,
  signal: AbortSignal,
): { serve: (request: Request) => Promise<Response>; verify: () => void } {
  const metadata = runnerRegistry(log)
  const registry = new Map(pins.map((pin) => [new URL(pin.url).pathname, pin]))
  const failures = new Map<string, Error>()
  let total = 0
  const expected = registry.size
  let verified = 0
  async function serve(request: Request) {
    const url = new URL(request.url)
    if (request.method !== 'GET' || url.origin !== guestRegistry || url.search || url.hash) {
      return new Response(null, { status: 403 })
    }
    const pin = registry.get(url.pathname)
    if (pin) {
      // Only hold archives that pnpm is currently reading.
      let bytes
      try {
        bytes = await download(pin, undefined, AbortSignal.any([request.signal, signal]))
        total += bytes.length
        if (bytes.length > 64 * mib || total > 192 * mib) {
          throw new Error('Next.js trace inputs exceed 64 MiB per file or 192 MiB total.')
        }
      } catch (error) {
        failures.set(
          url.pathname,
          error instanceof Error ? error : new Error('Trace download failed.'),
        )
        return new Response(null, { status: 503 })
      }
      failures.delete(url.pathname)
      registry.delete(url.pathname)
      verified++
      if (verified % Math.ceil(expected / 20) === 0 || verified === expected) {
        log(
          `Verified ${String(verified)} / ${String(expected)} locked packages for the server trace`,
          44 + (9 * verified) / expected,
        )
      }
      return new Response(bytes)
    }
    if (url.pathname.endsWith('.tgz')) {
      return new Response(null, { status: 404 })
    }
    return await metadata(
      new Request(request, { signal: AbortSignal.any([request.signal, signal]) }),
    )
  }
  function verify() {
    const failure = failures.values().next().value
    if (failure) {
      throw failure
    }
  }
  return { serve, verify }
}

export async function runnerNext(
  files: ReadonlyMap<string, Uint8Array>,
  tool: Uint8Array<ArrayBuffer>,
  log: BuildLog,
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
  log('Preparing the Next.js server trace in a separate guest', 35)
  const inputs = new MemoryFs()
  await buildTools(inputs, signal)
  signal.throwIfAborted()
  await unpackPackage(tool, ['pnpm'], inputs)
  inputs.writeFile('pnpm-lock.yaml', lock)
  inputs.writeFile('project', manifest)
  let registry: ReturnType<typeof traceRegistry> | undefined
  async function serve(request: Request) {
    return registry ? await registry.serve(request) : new Response(null, { status: 403 })
  }
  const source = new MemoryFs()
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    net: fetchRoutes(undefined, { 'npm.invalid': serve }),
    memoryMiB: 1280,
    mounts: {
      '/archives': { fs: inputs, readOnly: true },
      '/source': { fs: source, readOnly: true },
    },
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
ln -s /archives/pnpm/pnpm /bin/pnpm
mkdir -p /tmp/builder`,
      ],
      '/tmp',
    )
    inputs.rm('libs')
    log('Reading the Next.js lockfile', 38)
    const original = await readPnpmLock(vm, '/archives', signal)
    inputs.rm('pnpm-lock.yaml')
    log('Following route imports', 40)
    const external = await runnerImports(vm, source, files, original, signal, webpack)
    await run('rm', [
      '-rf',
      '/tmp/deps',
      '/tmp/graph',
      '/tmp/graph.json',
      '/tmp/resolved',
      '/tmp/resolved.json',
      '/tmp/package/bin/esbuild',
    ])
    log(
      `Tracing ${String(external.size)} external imports from the route graph: ${Array.from(external.keys()).join(', ')}`,
      42,
    )
    inputs.writeFile(
      webpack ? 'webpack' : 'external',
      JSON.stringify([...external.values()].flatMap((entry) => entry.paths)),
    )
    const project = traceWorkspace(original, spec, external, webpack)
    inputs.writeFile('package.json', project.manifest)
    inputs.writeFile('pnpm-workspace.yaml', project.workspace)
    inputs.writeFile('staged', project.lock)
    await run('sh', [
      '-ec',
      'cp /archives/package.json /archives/pnpm-workspace.yaml .; cp /archives/staged pnpm-lock.yaml',
    ])
    registry = traceRegistry(project.pins, log, signal)
    log('Installing locked Next.js packages with pnpm for Linux x64 musl', 44)
    await run('/bin/pnpm', [
      'install',
      '--frozen-lockfile',
      '--ignore-scripts',
      '--os=linux',
      '--cpu=x64',
      '--libc=musl',
      `--registry=${guestRegistry}`,
      '--config.network-concurrency=4',
      '--config.fetch-retries=1',
      '--config.fetch-timeout=120000',
    ])
    registry.verify()
    registry = undefined
    await run('cp', ['/archives/project', 'package.json'])
    log('Tracing the Next.js standalone server without compiling the framework.', 54)
    const manifests = await run('/bin/bun', ['-e', traceServer])
    if (!webpack && external.size > 0) {
      try {
        log('Tracing external package imports with Next.js', 57)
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
