import { createKernel, MemoryFs } from 'unkernel/web'
import type { KernelHandle } from 'unkernel/web'

import { array, fields, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { configuredEntries } from './javascript-config.ts'
import type { BrowserBundle } from './javascript-config.ts'
import { defaultEntries, entryCandidates, WORKSPACE } from './javascript-entries.ts'
import {
  AbsentOptionalPackage,
  guestPackage,
  lockedDependency,
  lockedPackages,
  optionalPeer,
  PACKAGE,
  packageAt,
  requirement,
  resolvePackage,
  rootPackages,
} from './javascript-npm.ts'
import type { Manifest, PackagePin, Registry } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { unpackPackage } from './npm-archive.ts'
import { buildTools, installBundlePackages, setup } from './project-script.ts'

export const compiler = {
  url: 'https://registry.npmjs.org/@esbuild/linux-arm64/-/linux-arm64-0.28.2.tgz',
  sha512:
    'pW4AC0P3it8c7do9MVM4p51FzHzdM/TZrerurgRcHJ2WTa1VQ1CIq18xncfpBJw4ojkiZZrKW2yIBWBP92j6Ug==',
}

type Files = ReadonlyMap<string, Uint8Array>
const SOURCE = '/tmp/project/source'
const LINKS = '/tmp/project/links'
const OUT = '/tmp/output'
const STORE = '../../node_modules/.bun/'
const SCRIPT = /\.[cm]?[jt]sx?$/u
const DECLARATION = /\.d\.[cm]?ts$/u
const ROUTE =
  /^(?:src\/)?(?:pages\/.+|app\/(?:.*\/)?(?:page|route|layout|default|error|loading|not-found|global-error|template|sitemap|robots|manifest|icon|opengraph-image|twitter-image))\.[cm]?[jt]sx?$/u
const TEST = /(?:^|\/)(?:__tests__|tests?|fixtures)\/|\.(?:spec|test)\.[^.]+$/u
const CJS = /\.c[jt]s$/u
const MISSING =
  /^✘ \[ERROR\] Could not resolve "(?<pkg>(?:@[^/"]+\/)?[^/"]+)(?:\/[^"]*)?"\n\n +(?<issuer>[^\n]+):\d+:\d+:/gmu

function relative(path: string) {
  return (
    !path.includes('\\') &&
    !path.includes('\0') &&
    path
      .split('/')
      .every((part) => part !== '' && part !== '.' && part !== '..' && part !== 'node_modules')
  )
}

function sourceFile(path: string) {
  return (
    relative(path) &&
    !path.includes('=') &&
    !path.includes('*') &&
    SCRIPT.test(path) &&
    !DECLARATION.test(path)
  )
}

export function nextRoutes(files: Files): string[] {
  if (requirement(packageAt(files, 'package.json'), 'next') === null) {
    return []
  }
  return [...files.keys()]
    .filter((path) => ROUTE.test(path) && sourceFile(path) && !TEST.test(path))
    .toSorted()
}

// Resolve local tsconfig paths before deciding which non-package imports
// have no source until the project's generators run. Never expand globs.
export function unresolvedAliases(metadata: unknown): string[] {
  const paths = new Set<string>()
  for (const output of fields(fields(metadata).get('outputs')).values()) {
    for (const value of array(fields(output).get('imports'))) {
      const item = fields(value)
      const path = string(item.get('path'))
      if (
        item.get('external') === true &&
        (path.startsWith('@/') || path.startsWith('~/')) &&
        relative(path) &&
        !path.includes('*')
      ) {
        paths.add(path)
      }
    }
  }
  return [...paths].toSorted()
}

function clean(path: string) {
  return path.startsWith('./') ? path.slice(2) : path
}

const CONDITIONS = ['.', 'source', 'import', 'default', 'require']
const NODE_CONDITIONS = ['.', 'source', 'node', 'import', 'default', 'require']

function declared(value: unknown, conditions: readonly string[]): string[] {
  if (typeof value === 'string') {
    return [value]
  }
  if (value === null || typeof value !== 'object') {
    return []
  }
  if (Array.isArray(value)) {
    return value.flatMap((item) => declared(item, conditions))
  }
  const options = fields(value)
  return conditions.flatMap((key) => declared(options.get(key), conditions))
}

// A committed CommonJS entry can load generated files that are missing from Git.
const DIST_IMPORT =
  /^\s*(?:module\.exports|(?:const|let|var)\s[^=\n]+)\s*=\s*require\(\s*['"](?<path>\.{1,2}\/(?:\.\.\/)*dist\/[^'"]+)['"]\s*\)/gmu

function missingOutput(files: Files, file: string) {
  const text = new TextDecoder().decode(files.get(file))
  return [...text.matchAll(DIST_IMPORT)].some(({ groups }) => {
    const { pathname } = new URL(groups?.['path'] ?? '', `file:///${encodeURI(file)}`)
    return !files.has(decodeURI(pathname.slice(1)))
  })
}

const DIST_ENTRY = /^dist\/(.+)\.[cm]?js$/u

function entryHints(manifest: Manifest, root: boolean) {
  // The root entry is bundled for Node. Workspace targets also resolve imports from
  // an explicit entry, so their selection stays independent of both root rules.
  return ['source', 'exports', 'module', 'main', 'browser', 'bin']
    .flatMap((field) => declared(manifest.get(field), root ? NODE_CONDITIONS : CONDITIONS))
    .map((path) => clean(path))
}

export function declaredRootEntry(files: Files): boolean {
  return entryHints(packageAt(files, 'package.json'), true).some((path) => files.has(path))
}

export function rootSource(files: Files): string | undefined {
  return guess(files, '', packageAt(files, 'package.json'), false)
}

function guess(files: Files, dir: string, manifest: Manifest, conventional = true) {
  const root = dir === ''
  const hints = entryHints(manifest, root)
  // A published dist/plugin.mjs may only exist as src/plugin.ts in Git.
  // Prefer a real exported file, then the matching source before generic names.
  const sources = hints.flatMap((file) => {
    const stem = DIST_ENTRY.exec(file)?.[1]
    return stem === undefined ? [] : entryCandidates(`src/${stem}`)
  })
  const defaults = conventional ? defaultEntries : []
  return [...hints, ...sources, ...defaults]
    .map((file) => dir + file)
    .find((file) => sourceFile(file) && files.has(file) && !(root && missingOutput(files, file)))
}

function manifestAt(path: string, manifests: ReadonlyMap<string, Manifest>) {
  let directory = path
  while (directory.includes('/')) {
    directory = directory.slice(0, directory.lastIndexOf('/'))
    const manifest = manifests.get(`${directory}/`)
    if (manifest) {
      return { manifest, directory }
    }
  }
  return { manifest: manifests.get('') ?? new Map<string, unknown>(), directory: '' }
}

function exportMap(value: unknown) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? fields(value)
    : new Map<string, unknown>()
}

const DIST_REQUIRE = /^module\.exports\s*=\s*require\(\s*['"]\.\/(dist\/[^'"]+)['"]\s*\);?$/u
const WRAPPER_LINE =
  /^(?:['"]use strict['"];?|if\s*\(process\.env\.NODE_ENV\s*===\s*['"]production['"]\)\s*\{|\}\s*else\s*\{|\})$/u

function missingWrapper(files: Files, path: string, dir: string) {
  let missing = false
  for (const line of new TextDecoder().decode(files.get(path)).split('\n')) {
    const text = line.trim()
    if (!text || WRAPPER_LINE.test(text)) {
      continue
    }
    const dist = DIST_REQUIRE.exec(text)?.[1]
    if (dist === undefined) {
      return false
    }
    missing ||= !files.has(dir + dist)
  }
  return missing
}

function workspaceTarget(files: Files, path: string, manifest: Manifest) {
  const dir = path.slice(0, path.lastIndexOf('/') + 1)
  // Some workspaces commit only the CommonJS wrapper of their published entry.
  if (
    path === `${dir}index.js` &&
    files.has(`${dir}src/index.ts`) &&
    missingWrapper(files, path, dir)
  ) {
    return `${dir}src/index.ts`
  }
  // A file alias would append the imported subpath to index.ts.
  if (
    path.endsWith('/src/index.ts') &&
    !files.has(`${dir}package.json`) &&
    [...exportMap(manifest.get('exports')).keys()].some((key) => key.startsWith('./'))
  ) {
    return dir.slice(0, -1)
  }
  return path
}

function selfImports(files: Files, root: Manifest) {
  const name = root.get('name')
  const aliases: string[] = []
  if (typeof name !== 'string' || !PACKAGE.test(name)) {
    return aliases
  }
  for (const [key, conditions] of exportMap(root.get('exports'))) {
    const subpath = clean(key)
    const exports = exportMap(conditions)
    const source = exports.get('dev')
    const output = exports.get('default')
    if (
      key.startsWith('./') &&
      relative(subpath) &&
      !subpath.includes('=') &&
      !subpath.includes('*') &&
      // Leave any platform-specific conditions to esbuild.
      exports.size === 2 &&
      typeof output === 'string' &&
      output.startsWith('./') &&
      !files.has(clean(output)) &&
      typeof source === 'string' &&
      source.startsWith('./') &&
      sourceFile(clean(source)) &&
      files.has(clean(source))
    ) {
      aliases.push(`--alias:${name}/${subpath}=${source}`)
    }
  }
  return aliases
}

function committedModules(path: string) {
  return path.split('/').includes('node_modules')
}

interface Plan {
  readonly entries: string[]
  readonly routes: string[]
  readonly aliases: string[]
  readonly groups: Map<string, string[]>
  readonly manifests: Map<string, Manifest>
  readonly browser: Map<string, BrowserBundle>
}

export function javascriptPlan(files: Files, entry: string, log?: (message: string) => void): Plan {
  const root = packageAt(files, 'package.json')
  const manifests = new Map([['', root]])
  const workspaces = new Map<string, string>()
  for (const path of files.keys()) {
    if (committedModules(path)) {
      continue
    }
    if (!relative(path)) {
      throw new Error(`Invalid JavaScript source path: ${path}`)
    }
    const dir = WORKSPACE.exec(path)?.groups?.['dir']
    if (dir !== undefined) {
      const manifest = packageAt(files, path)
      manifests.set(dir, manifest)
      const name = manifest.get('name')
      const target = guess(files, dir, manifest)
      if (target !== undefined && typeof name === 'string' && PACKAGE.test(name)) {
        workspaces.set(name, target)
      }
    }
  }

  const { entries: configured, browser } = configuredEntries(
    files,
    entry.trim() ? new Map() : manifests,
    sourceFile,
    log,
  )
  const conventional = workspaces.size === 0 && configured.size === 0 && browser.size === 0
  const rootEntry = guess(files, '', root, conventional)
  const defaults = rootEntry === undefined ? [...workspaces.values()] : [rootEntry]
  const entries = entry.trim()
    ? entry.split(',').map((path) => clean(path.trim()))
    : [...new Set([...defaults, ...configured, ...browser.keys()])].toSorted()
  const routes = entry.trim() ? [] : nextRoutes(files)
  if (entries.length === 0 && routes.length === 0) {
    throw new Error(
      'No JavaScript entry found. Specify a repository-relative .js, .ts or .tsx path.',
    )
  }
  const groups = new Map<string, string[]>()
  for (const file of new Set(entries)) {
    if (browser.has(file)) {
      continue
    }
    if (!sourceFile(file) || !files.has(file)) {
      throw new Error(`Missing or invalid JavaScript entry: ${file}`)
    }
    const { manifest } = manifestAt(file, manifests)
    const cjs = CJS.test(file) || (file.endsWith('.js') && manifest.get('type') !== 'module')
    const format = cjs ? 'cjs' : 'esm'
    const list = groups.get(format) ?? []
    list.push(`./${file}`)
    groups.set(format, list)
  }
  const aliases = entry.trim() ? selfImports(files, root) : []
  for (const [name, path] of workspaces) {
    const target = entry.trim()
      ? workspaceTarget(files, path, manifestAt(path, manifests).manifest)
      : path
    aliases.push(`--alias:${name}=./${target}`)
  }
  return { entries, routes, aliases, groups, manifests, browser }
}

function sourceBytes(data: Uint8Array, bundle?: BrowserBundle) {
  if (!bundle || bundle.replacements.size === 0) {
    return data
  }
  let text = new TextDecoder().decode(data)
  for (const [key, value] of bundle.replacements) {
    text = text.replaceAll(key, () => value)
  }
  return new TextEncoder().encode(text)
}

async function command(vm: KernelHandle, file: string, args: string[], input = '') {
  const result = await vm.exec(file, args, { input })
  if (result.exitCode !== 0) {
    throw new Error(result.stderr || `${file} stopped in the build guest.`)
  }
  return result.stdout
}

interface DependencyLink {
  name: string
  directory: string
  spec: string
  pin: PackagePin | undefined
  /** A guarded import without a lockfile. It stays external if nothing provides the package:
   * a version in the declared range, or for a peer the one in the root node_modules. */
  optional?: 'range' | 'peer'
}

interface BundleGraph {
  meta: unknown
  locked: Registry
  contexts: ReadonlyMap<string, string>
}

function* externalPaths(file: unknown) {
  for (const value of array(fields(file).get('imports'))) {
    const item = fields(value)
    if (item.get('external') === true) {
      yield string(item.get('path'))
    }
  }
}

// esbuild leaves unresolved imports inside try/catch external without an error.
// Intersect inputs with the emitted imports so tree-shaken code stays excluded.
function* guardedImports(meta: unknown) {
  const graph = fields(meta)
  const emitted = new Set<string>()
  for (const output of fields(graph.get('outputs')).values()) {
    for (const path of externalPaths(output)) {
      emitted.add(path)
    }
  }
  for (const [issuer, input] of fields(graph.get('inputs'))) {
    for (const path of externalPaths(input)) {
      if (emitted.has(path)) {
        const name = path
          .split('/')
          .slice(0, path.startsWith('@') ? 2 : 1)
          .join('/')
        if (PACKAGE.test(name)) {
          yield { issuer, name }
        }
      }
    }
  }
}

function guardedLink(manifest: Manifest, name: string, published: boolean) {
  for (const section of ['dependencies', 'optionalDependencies']) {
    const spec = exportMap(manifest.get(section)).get(name)
    if (typeof spec === 'string') {
      return { spec, optional: 'range' as const }
    }
  }
  const peer = exportMap(manifest.get('peerDependencies')).has(name) || optionalPeer(manifest, name)
  // A production install omits the project's own development dependencies.
  const omitted = !published && exportMap(manifest.get('devDependencies')).has(name)
  return peer && !omitted ? { spec: '*', optional: 'peer' as const } : undefined
}

export function missingPackages(
  diagnostics: string,
  manifests: ReadonlyMap<string, Manifest>,
  installed: ReadonlySet<string>,
  graph?: BundleGraph,
): Map<string, DependencyLink> {
  const pending = new Map<string, DependencyLink>()
  function enqueue(
    directory: string,
    name: string,
    spec: string,
    pin?: PackagePin,
    optional?: DependencyLink['optional'],
  ) {
    const key = `${directory}node_modules/${name}`
    if (!installed.has(key)) {
      pending.set(key, { name, directory, spec, pin, ...(optional && { optional }) })
    }
  }
  for (const match of diagnostics.matchAll(MISSING)) {
    const { pkg: name, issuer } = match.groups ?? {}
    if (name === undefined || issuer === undefined || !PACKAGE.test(name)) {
      continue
    }
    const { manifest, directory } = manifestAt(issuer, manifests)
    const spec = requirement(manifest, name)
    if (spec === null) {
      continue
    }
    enqueue(directory ? `${directory}/` : '', name, spec)
    // A root link is also visible to every workspace. Shadow it before
    // esbuild runs again, including workspaces bundled in a later format.
    if (!directory) {
      for (const [dir, workspace] of manifests) {
        if (!dir || dir.startsWith(STORE)) {
          continue
        }
        const local = requirement(workspace, name)
        if (local !== null && local !== spec) {
          enqueue(dir, name, local)
        }
      }
    }
  }
  if (graph) {
    for (const { issuer, name } of guardedImports(graph.meta)) {
      const { manifest, directory } = manifestAt(issuer, manifests)
      const dir = directory ? `${directory}/` : ''
      if (graph.locked.unlocked === true) {
        const link = guardedLink(manifest, name, dir.startsWith(STORE))
        if (link) {
          enqueue(dir, name, link.spec, undefined, link.optional)
        }
        continue
      }
      if (!graph.locked.bun && !graph.locked.has(name)) {
        continue
      }
      const spec = requirement(manifest, name)
      const context = graph.contexts.get(dir)
      if (
        (spec === null && !optionalPeer(manifest, name)) ||
        (dir.startsWith(STORE) && context === undefined)
      ) {
        continue
      }
      const pin = lockedDependency(graph.locked, directory, context, name, spec ?? '*')
      if (pin) {
        enqueue(dir, name, pin.version, pin)
      }
    }
  }
  return pending
}

// The scanner understands Bun's 16-hex peer suffix. Give each physical npm
// location or pnpm snapshot its own links, even for the same package version.
export function packageDirectory(
  name: string,
  pin: PackagePin,
  stores: Map<string, string>,
  contexts: Map<string, string>,
): string {
  const id = `${STORE}${name.replace('/', '+')}@${pin.version}`
  if (pin.context === undefined) {
    return `${id}/node_modules/${name}/`
  }
  const known = stores.get(pin.context)
  if (known !== undefined) {
    return known
  }
  const path = `${id}+${stores.size.toString(16).padStart(16, '0')}/node_modules/${name}/`
  stores.set(pin.context, path)
  contexts.set(path, pin.context)
  return path
}

/** Finds scripts that load an optional peer. Many packages declare one only for its types. */
export function loadsPackage(files: MemoryFs, directory: string, name: string): boolean {
  const calls = ['require', 'import'].flatMap((call) => [
    `${call}('${name}')`,
    `${call}("${name}")`,
  ])
  return files.readdir(directory).some((entry) => {
    const path = `${directory}/${entry.name}`
    if (entry.type === 'dir') {
      return loadsPackage(files, path, name)
    }
    if (!SCRIPT.test(path) || DECLARATION.test(path)) {
      return false
    }
    const text = files.readText(path)
    return calls.some((call) => text.includes(call))
  })
}

// The guest creates every link itself, since it can cache a missing path on a
// mount. Package contents land in directories it has not looked up before.
const linkPackages = `
while read -r target link; do
  mkdir -p "\${link%/*}"
  ln -s "$target" "$link"
done
`

export async function buildJS(
  files: Files,
  entry: string,
  log: BuildLog,
  mode: 'bundle' | 'pinned' | 'install' = 'bundle',
): Promise<{ archive: Uint8Array<ArrayBuffer>; warnings: string[] }> {
  const { entries, routes, aliases, groups, manifests, browser } = javascriptPlan(files, entry, log)
  const locks = lockedPackages(files)
  if (entries.length > 0) {
    log(`Building ${entries.join(', ')} in the offline Linux guest`, 36)
  }
  const src = new MemoryFs()
  for (const [path, data] of files) {
    // Committed fixture installs must never shadow the verified package store.
    if (!committedModules(path)) {
      src.writeFile(path, sourceBytes(data, browser.get(path)))
    }
  }
  // The guest can cache a missing path on the read-only source mount.
  // Mount stable links up front and make later installs visible inside Linux.
  if (mode !== 'install') {
    for (const dir of manifests.keys()) {
      src.writeLink(`${dir}node_modules`, `${LINKS}/${dir}node_modules`)
    }
  }
  const inputs = mode === 'install' ? new MemoryFs() : undefined
  const tools = new MemoryFs()
  const store = new MemoryFs()
  async function loadCompiler() {
    await unpackPackage(await download(compiler), ['esbuild'], tools)
  }
  // The guest boots while these fill its mounts.
  const ready = Promise.all([loadCompiler(), inputs && buildTools(inputs)])
  void Promise.allSettled([ready])
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    memoryMiB: inputs ? 2048 : 1024,
    mounts: {
      [SOURCE]: { fs: src, readOnly: true },
      '/tmp/node_modules/.bun': { fs: store },
      '/tools': { fs: tools, readOnly: true },
      ...(inputs ? { '/archives': { fs: inputs, readOnly: true } } : {}),
    },
  })
  const installed = new Set<string>()
  const contexts = new Map<string, string>()
  const stores = new Map<string, string>()
  const rootPackage = rootPackages(packageAt(files, 'package.json'))

  const warnings = new Set<string>()
  function omitted(name: string, error: unknown) {
    const reason = error instanceof Error ? error.message : String(error)
    const message = `Leaving ${name} external. ${reason}`
    log(message)
    if (!(error instanceof AbsentOptionalPackage)) {
      warnings.add(message)
    }
  }

  // Keeps the order of links, which numbers the package directories.
  async function fetchPackages(links: ReadonlyMap<string, DependencyLink>, required: boolean) {
    const packages = new Map<string, { pin: PackagePin; archive: Uint8Array<ArrayBuffer> }>()
    async function fetchPackage(link: DependencyLink) {
      const { name, directory, spec, optional } = link
      const importer = directory.slice(0, -1)
      const context = contexts.get(directory)
      let { pin } = link
      if (optional) {
        pin = await (optional === 'peer' ? rootPackage(name) : guestPackage(name, spec))
      }
      pin ??=
        mode === 'pinned'
          ? lockedDependency(locks, importer, context, name, spec)
          : await resolvePackage(locks, name, spec, importer, context)
      if (!pin) {
        throw new Error(`Missing pnpm lockfile pin for ${name}@${spec}.`)
      }
      const path =
        pin.context === undefined
          ? packageDirectory(name, pin, stores, contexts)
          : stores.get(pin.context)
      // A known package needs only another link.
      return {
        pin,
        archive: path !== undefined && manifests.has(path) ? new Uint8Array() : await download(pin),
      }
    }
    const queue = links.entries()
    async function next() {
      for (const [key, link] of queue) {
        try {
          // oxlint-disable-next-line no-await-in-loop -- limit concurrent registry requests.
          packages.set(key, await fetchPackage(link))
        } catch (error) {
          // esbuild may never reach a declared package. It reports a missing one later.
          if (required && !link.optional) {
            throw error
          }
          if (required) {
            omitted(link.name, error)
          }
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(links.size, 16) }, next))
    return new Map(
      [...links.keys()].flatMap((key) => {
        const found = packages.get(key)
        return found ? [[key, found] as const] : []
      }),
    )
  }

  let unpacked = 0
  /** Unpacks a new package. Returns links for the dependencies it declares. */
  async function addPackage(
    name: string,
    pin: PackagePin,
    archive: Uint8Array<ArrayBuffer>,
    dest: string,
  ) {
    log(`Verifying ${name}@${pin.version}`)
    const path = dest.slice(STORE.length, -1)
    await unpackPackage(archive, [path], store, (length) => {
      unpacked += length
      if (unpacked > 1536 * 1024 ** 2) {
        throw new Error('Unpacked npm packages exceed 1.5 GiB.')
      }
    })
    const manifest = fields(parse(store.readText(`${path}/package.json`)))
    if (manifest.get('name') !== name || manifest.get('version') !== pin.version) {
      throw new Error(`The tarball for ${name}@${pin.version} has a different identity.`)
    }
    manifests.set(dest, manifest)
    const links: DependencyLink[] = []
    for (const [dep, spec] of exportMap(manifest.get('dependencies'))) {
      if (typeof spec === 'string') {
        links.push({ name: dep, directory: dest, spec, pin: undefined })
      }
    }
    if (locks.unlocked === true) {
      for (const peer of exportMap(manifest.get('peerDependenciesMeta')).keys()) {
        const link = guardedLink(manifest, peer, true)
        if (link?.optional === 'peer' && loadsPackage(store, path, peer)) {
          links.push({ name: peer, directory: dest, pin: undefined, ...link })
        }
      }
    }
    return links.filter(
      ({ name: dep }) => PACKAGE.test(dep) && !store.exists(`${path}/node_modules/${dep}`),
    )
  }

  // Bundling one more dependency level takes the emulated esbuild seconds. Add the
  // declared dependencies of each package now instead of waiting for it to miss them.
  // Returns whether it linked any package.
  async function install(missing: ReadonlyMap<string, DependencyLink>) {
    // Try each optional package once, whether or not something provides it.
    for (const [key, { optional }] of missing) {
      if (optional) {
        installed.add(key)
      }
    }
    let size = 0
    let script = ''
    for (let links = missing; links.size > 0;) {
      const required = links === missing
      const following = new Map<string, DependencyLink>()
      // oxlint-disable-next-line no-await-in-loop -- each level declares the next one.
      const packages = await fetchPackages(links, required)
      for (const [key, { pin, archive }] of packages) {
        const { name, directory, optional } = links.get(key) ?? { name: '', directory: '' }
        const dest = packageDirectory(name, pin, stores, contexts)
        try {
          // oxlint-disable-next-line no-await-in-loop -- limit memory usage in a browser tab.
          const next = manifests.has(dest) ? [] : await addPackage(name, pin, archive, dest)
          size += archive.length
          for (const link of size < 64 * 1024 ** 2 ? next : []) {
            following.set(`${dest}node_modules/${link.name}`, link)
          }
        } catch (error) {
          if (required && !optional) {
            throw error
          }
          if (required) {
            omitted(name, error)
          }
          continue
        }
        // Keep each package's links next to its real versioned directory. The source maps
        // retain the package identities and unrelated importers can use different versions.
        const root = directory.startsWith(STORE) ? SOURCE : LINKS
        script += `${SOURCE}/${dest.slice(0, -1)} ${root}/${directory}node_modules/${name}\n`
        installed.add(key)
      }
      links = following
    }
    if (script) {
      await command(vm, 'sh', ['-ec', linkPackages], script)
    }
    return script !== ''
  }

  // Let esbuild discover reachable imports, including conditional exports. Only
  // a declared, unresolved npm import can authorize fetching a package and its
  // declared dependencies.
  async function bundle(args: string[]): Promise<void> {
    const trace =
      !inputs &&
      (Boolean(locks.npm ?? locks.pnpm ?? locks.bun) || locks.unlocked === true) &&
      !args.includes('--packages=external')
    const result = await vm.exec(
      '/tools/esbuild/bin/esbuild',
      [
        ...args,
        ...aliases,
        ...(trace ? ['--metafile=/tmp/imports.json'] : []),
        '--bundle',
        '--target=es2022',
        '--loader:.ttf=file',
        '--loader:.woff2=file',
        '--log-limit=0',
        '--color=false',
        '--sourcemap',
      ],
      { cwd: SOURCE },
    )
    let graph: BundleGraph | undefined
    if (result.exitCode === 0) {
      if (!trace) {
        return
      }
      const report = await vm.exec('cat', ['/tmp/imports.json'], { maxBuffer: 32 * 1024 ** 2 })
      if (report.exitCode !== 0) {
        throw new Error('Could not read the bundle dependency graph.')
      }
      graph = { meta: parse(report.stdout), locked: locks, contexts }
    } else if (inputs) {
      throw new Error(result.stderr || 'Could not bundle the locked project.')
    }
    const pending = missingPackages(result.stderr, manifests, installed, graph)
    if (pending.size === 0) {
      if (result.exitCode === 0) {
        return
      }
      throw new Error(result.stderr || 'esbuild exited without a bundle.')
    }
    const linked = await install(pending)
    if (linked || result.exitCode !== 0) {
      await bundle(args)
    }
  }

  try {
    await ready
    if (inputs) {
      await command(vm, 'sh', ['-ec', setup])
      await installBundlePackages(vm, src, SOURCE, log)
    }
    for (const [format, paths] of groups) {
      // oxlint-disable-next-line no-await-in-loop -- both groups share the guest store.
      await bundle([
        ...paths,
        '--platform=node',
        `--format=${format}`,
        `--out-extension:.js=.${format === 'esm' ? 'mjs' : 'cjs'}`,
        '--outbase=.',
        `--outdir=${OUT}`,
      ])
    }
    for (const [input, { output, name }] of browser) {
      // oxlint-disable-next-line no-await-in-loop -- each browser bundle has its own output name.
      await bundle([
        `./${input}`,
        '--platform=browser',
        '--format=iife',
        '--minify',
        ...(name === undefined ? [] : [`--global-name=${name}`]),
        `--outfile=${OUT}/${output}`,
      ])
    }
    if (routes.length > 0) {
      log(`Bundling ${String(routes.length)} Next.js route entries with shared chunks`, 61)
      const args = [
        ...routes.map((path) => `./${path}`),
        '--platform=node',
        '--format=esm',
        '--jsx=automatic',
        '--outbase=.',
        '--splitting',
      ]
      const external = ['--packages=external']
      if (inputs) {
        await bundle([
          ...args,
          '--packages=external',
          '--metafile=/tmp/graph.json',
          '--outdir=/tmp/graph',
        ])
        const graph = await vm.exec('cat', ['/tmp/graph.json'], { maxBuffer: 32 * 1024 ** 2 })
        if (graph.exitCode !== 0) {
          throw new Error('Could not read the route dependency graph.')
        }
        const unresolved = unresolvedAliases(parse(graph.stdout))
        log(`Bundling locked packages. Leaving ${['next', ...unresolved].join(', ')} external.`, 68)
        external.length = 0
        external.push('--external:next', ...unresolved.map((path) => `--external:${path}`))
      }
      await bundle([
        ...args,
        ...external,
        `--metafile=${OUT}/routes.json`,
        `--outdir=${OUT}/routes`,
      ])
    }
    log('Packing the JavaScript bundles', 76)
    const tar = await vm.exec('tar', ['-cf', '-', '.'], {
      cwd: OUT,
      encoding: 'buffer',
      maxBuffer: 192 * 1024 ** 2,
    })
    if (tar.exitCode !== 0 || tar.stdout.length === 0) {
      throw new Error('Could not package the JavaScript bundles.')
    }
    return { archive: tar.stdout.slice(), warnings: [...warnings] }
  } finally {
    await vm.stop()
  }
}
