import type { KernelHandle, MemoryFs } from 'unkernel/web'

import { array, fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { PACKAGE, registryPin } from './javascript-npm.ts'
import { javascriptPlan } from './javascript.ts'
import { pnpmLockDocument } from './pnpm-lock.ts'

const compiler = {
  url: 'https://registry.npmjs.org/@esbuild/linux-arm64/-/linux-arm64-0.28.2.tgz',
  sha512:
    'pW4AC0P3it8c7do9MVM4p51FzHzdM/TZrerurgRcHJ2WTa1VQ1CIq18xncfpBJw4ojkiZZrKW2yIBWBP92j6Ug==',
}

type Imports = Map<string, { specifier: string; version: string; paths: string[] }>
const packageName = /^((?:@[^/]+\/)?[^/]+)/u
const comment = /^\s*\/\/[^\n]*$/gmu
const finalComma = /,\s*\]$/u
const versionPrefix = /^[^(]+/u

const packagePath = /^(?:@[a-z\d][a-z\d._-]*\/)?[a-z\d][a-z\d._-]*(?:\/[a-z\d_-][a-z\d._-]*)*$/iu
function packageImports(graph: unknown) {
  const imports = new Map<string, Set<string>>()
  for (const output of fields(fields(graph).get('outputs')).values()) {
    for (const value of array(fields(output).get('imports'))) {
      const item = fields(value)
      const path = string(item.get('path'))
      const name = packageName.exec(path)?.[1]
      if (item.get('external') === true && name !== undefined && packagePath.test(path)) {
        const paths = imports.get(name) ?? new Set<string>()
        paths.add(path)
        imports.set(name, paths)
      }
    }
  }
  return imports
}

// Trace only direct imports, their required project peers and dependencies
// reached through their published entrypoints. A lock edge alone is insufficient.
export async function externalImports(
  lock: unknown,
  graph: unknown,
  config: string | undefined,
  inspect: (name: string, version: string, paths: string[]) => Promise<unknown>,
): Promise<Imports> {
  const files = pnpmLockDocument(lock)
  const root = fields(fields(files.get('importers')).get('.'))
  const deps = fields(root.get('dependencies'))
  const snapshots = fields(files.get('snapshots'))
  // Pages Router with Webpack externalizes package imports by default.
  // The installed framework excludes its optimized imports before tracing.
  const allowed =
    config === undefined
      ? new Set(deps.keys())
      : new Set(
          array(parse(config.trim().replaceAll(comment, '').replace(finalComma, ']'))).map((name) =>
            string(name),
          ),
        )
  const found: Imports = new Map()
  const ambiguous = new Set<string>()
  function consider(name: string, version: string, paths: Iterable<string> = [name]) {
    if (!allowed.has(name) || !PACKAGE.test(name) || !snapshots.has(`${name}@${version}`)) {
      return
    }
    const existing = found.get(name)
    if (existing && existing.version !== version) {
      ambiguous.add(name)
    }
    const direct = optional(deps.get(name), fields)
    if (direct && direct.get('version') !== version) {
      return
    }
    const specifier = direct ? string(direct.get('specifier')) : versionPrefix.exec(version)?.[0]
    if (specifier !== undefined) {
      found.set(name, {
        specifier,
        version,
        paths: [...new Set([...(existing?.paths ?? []), ...paths])],
      })
    }
  }
  const packages = fields(files.get('packages'))
  let count = 0
  for (const [name, paths] of packageImports(graph)) {
    if (name === 'next' || !deps.has(name)) {
      continue
    }
    const ref = string(fields(deps.get(name)).get('version'))
    consider(name, ref, paths)
    const snapshot = optional(snapshots.get(`${name}@${ref}`), fields)
    const version = versionPrefix.exec(ref)?.[0]
    if (version === undefined || !snapshot || allowed.has(name)) {
      continue
    }
    const pkg = fields(packages.get(`${name}@${version}`))
    const peers = optional(pkg.get('peerDependencies'), fields)
    const peerMeta = optional(pkg.get('peerDependenciesMeta'), fields)
    const candidates = new Map<string, string>()
    for (const [child, childRef] of optional(snapshot.get('dependencies'), fields) ?? []) {
      if (!allowed.has(child)) {
        continue
      }
      if (peers?.has(child) === true) {
        if (deps.has(child) && optional(peerMeta?.get(child), fields)?.get('optional') !== true) {
          consider(child, string(childRef))
        }
      } else {
        candidates.set(child, string(childRef))
      }
    }
    if (candidates.size === 0) {
      continue
    }
    if (++count > 12) {
      throw new Error('Too many direct package entrypoints to trace.')
    }
    // oxlint-disable-next-line no-await-in-loop -- reuse a single isolated compiler workspace.
    const resolved = packageImports(await inspect(name, version, [...paths]))
    for (const [child, childRef] of candidates) {
      const imports = resolved.get(child)
      if (imports) {
        consider(child, childRef, imports)
      }
    }
  }
  for (const name of ambiguous) {
    found.delete(name)
  }
  return found
}

// Compile the local route graph with all package imports external. The
// framework's own locked release declares which names remain external on Node.
export async function runnerImports(
  vm: KernelHandle,
  source: MemoryFs,
  files: ReadonlyMap<string, Uint8Array>,
  lock: unknown,
  signal: AbortSignal,
  webpack = false,
): Promise<Imports> {
  signal.throwIfAborted()
  const { routes, aliases } = javascriptPlan(files, '')
  if (routes.length === 0) {
    return new Map()
  }
  const lockData = pnpmLockDocument(lock)
  const root = fields(fields(lockData.get('importers')).get('.'))
  const ref = string(fields(fields(root.get('dependencies')).get('next')).get('version'))
  const version = versionPrefix.exec(ref)?.[0]
  if (version === undefined) {
    return new Map()
  }
  const entry = fields(fields(lockData.get('packages')).get(`next@${version}`))
  const pin = registryPin('next', version, string(fields(entry.get('resolution')).get('integrity')))
  const [next, esbuild] = await Promise.all([
    download(pin, undefined, signal),
    download(compiler, undefined, signal),
  ])
  signal.throwIfAborted()
  for (const [path, bytes] of files) {
    source.writeFile(path, bytes)
  }
  try {
    signal.throwIfAborted()
    const config = await vm.exec(
      'tar',
      ['-xOzf', '-', 'package/dist/lib/server-external-packages.jsonc'],
      { input: next, signal },
    )
    if (config.exitCode !== 0 || !config.stdout.trim()) {
      return new Map()
    }
    const unpack = await vm.exec('tar', ['-xzf', '-', '-C', '/tmp', 'package/bin/esbuild'], {
      input: esbuild,
      signal,
    })
    if (unpack.exitCode !== 0) {
      throw new Error('Could not load the route compiler.')
    }
    const result = await vm.exec(
      '/tmp/package/bin/esbuild',
      [
        ...routes.map((path) => `./${path}`),
        ...aliases,
        '--bundle',
        '--platform=node',
        '--format=esm',
        '--jsx=automatic',
        '--outbase=.',
        '--loader:.css=empty',
        '--splitting',
        '--packages=external',
        '--metafile=/tmp/graph.json',
        '--outdir=/tmp/graph',
      ],
      { cwd: '/source', signal },
    )
    if (result.exitCode !== 0) {
      return new Map()
    }
    const graph = await vm.exec('cat', ['/tmp/graph.json'], { signal, maxBuffer: 32 * 1024 ** 2 })
    if (graph.exitCode !== 0) {
      return new Map()
    }
    return await externalImports(
      lock,
      parse(graph.stdout),
      webpack ? undefined : config.stdout,
      async (name, release, paths) => {
        const pkg = fields(fields(lockData.get('packages')).get(`${name}@${release}`))
        const bundle = registryPin(
          name,
          release,
          string(fields(pkg.get('resolution')).get('integrity')),
        )
        const bytes = await download(bundle, undefined, signal)
        const dir = `/tmp/deps/node_modules/${name}`
        await vm.exec('mkdir', ['-p', dir], { signal })
        const extracted = await vm.exec('tar', ['-xzf', '-', '--strip-components=1', '-C', dir], {
          input: bytes,
          signal,
        })
        if (extracted.exitCode !== 0) {
          throw new Error(`Could not read ${name} entrypoints.`)
        }
        const built = await vm.exec(
          '/tmp/package/bin/esbuild',
          [
            ...paths.map((path) => `./node_modules/${path}`),
            '--bundle',
            '--platform=node',
            '--format=esm',
            '--packages=external',
            '--outdir=/tmp/resolved',
            '--metafile=/tmp/resolved.json',
          ],
          { cwd: '/tmp/deps', signal },
        )
        if (built.exitCode !== 0) {
          return { outputs: {} }
        }
        const meta = await vm.exec('cat', ['/tmp/resolved.json'], {
          signal,
          maxBuffer: 8 * 1024 ** 2,
        })
        return parse(meta.stdout)
      },
    )
  } finally {
    for (const name of source.list()) {
      source.rm(name, { recursive: true })
    }
  }
}
