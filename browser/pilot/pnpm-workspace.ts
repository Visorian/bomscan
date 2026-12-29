import { mapping, peerProviders, resolvedVersion } from '../../server/pnpm-lock.ts'
import { fields, optional } from '../../shared/json.ts'
import { WORKSPACE } from './javascript-entries.ts'
import { lockedPackages, PACKAGE, packageAt, registryPin } from './javascript-npm.ts'
import type { Manifest, Registry } from './javascript-npm.ts'
import { compatible, pnpmPath, workspaceLink } from './pnpm-lock.ts'
import type { ProductionPackage } from './production-files.ts'

export interface WorkspaceOption {
  name: string
  path: string
}

interface LockedWorkspace {
  externalPeers: (path: string) => Set<string> | undefined
  resolveFromRoot: boolean
  locked: Registry
  pnpm: NonNullable<Registry['pnpm']>
}

export interface WorkspacePlan extends LockedWorkspace {
  options: WorkspaceOption[]
}

const NO_ROOT_PEERS = /^resolvePeersFromWorkspaceRoot:[ \t]*false[ \t]*(?:#.*)?$/mu
const CONFIG_DEPENDENCIES = /^[ \t]+configDependencies:[ \t]*$/mu
const order = new Intl.Collator('en')
const runtime = ['dependencies', 'optionalDependencies']

function lockedWorkspace(
  files: ReadonlyMap<string, Uint8Array>,
): Omit<LockedWorkspace, 'externalPeers'> | undefined {
  const locked = lockedPackages(files)
  const pnpm = locked.pnpm
  if (pnpm?.document.get('lockfileVersion') !== '9.0' || pnpm.document.has('patchedDependencies')) {
    return undefined
  }
  const resolveFromRoot = !NO_ROOT_PEERS.test(
    new TextDecoder().decode(files.get('pnpm-workspace.yaml')),
  )
  return { locked, pnpm, resolveFromRoot }
}

// Auto-installed peers appear under dependencies in the lock. A link
// to the host app is not a request to install its entire workspace.
function peersOf(manifest: Manifest) {
  const peers = new Set(optional(manifest.get('peerDependencies'), fields)?.keys())
  for (const section of runtime) {
    for (const dependency of optional(manifest.get(section), fields)?.keys() ?? []) {
      peers.delete(dependency)
    }
  }
  return peers
}

export function workspacePlan(
  files: ReadonlyMap<string, Uint8Array>,
  mode: 'standard' | 'fallback' = 'standard',
): WorkspacePlan | undefined {
  const root = packageAt(files, 'package.json')
  if (mode === 'fallback') {
    const scripts = optional(root.get('scripts'), fields)
    if (scripts?.has('build') === true || scripts?.has('start') === true) {
      return undefined
    }
  } else if (
    root.get('private') !== true ||
    ['main', 'module', 'exports', 'bin', 'source'].some((key) => root.has(key)) ||
    runtime.some((section) => (optional(root.get(section), fields)?.size ?? 0) > 0)
  ) {
    return undefined
  }
  const workspace = lockedWorkspace(files)
  if (!workspace) {
    return undefined
  }
  const options: WorkspaceOption[] = []
  const externalPeers = new Map<string, Set<string>>()
  for (const [path, importer] of mapping(workspace.pnpm.document.get('importers'))) {
    // Importers are pnpm's resolved workspace members, including nonstandard directories.
    const file = path === '.' ? 'package.json' : `${path}/package.json`
    if (
      (mode === 'fallback' ? path === '.' || pnpmPath(path) : WORKSPACE.test(file)) &&
      files.has(file) &&
      runtime.some((section) => mapping(mapping(importer).get(section)).size > 0)
    ) {
      const manifest = packageAt(files, file)
      const name = manifest.get('name')
      externalPeers.set(path, peersOf(manifest))
      if (typeof name === 'string' && PACKAGE.test(name)) {
        options.push({ name, path })
      }
    }
  }
  options.sort((a, b) => order.compare(a.name, b.name))
  return options.length > 1
    ? { ...workspace, externalPeers: (path) => externalPeers.get(path), options }
    : undefined
}

function archive(locked: Registry, id: string, index: number): ProductionPackage {
  const at = id.lastIndexOf('@')
  const name = id.slice(0, at)
  const release = locked
    .get(name)
    ?.find((item) => item.pnpm === true && item.version === id.slice(at + 1))
  if (!release) {
    throw new Error(`Missing pnpm registry pin for ${id}.`)
  }
  const pin = registryPin(name, release.version, release.integrity)
  const dir = `node_modules/.pnpm/${String(index)}/node_modules/${name}`
  return { name, pin, dirs: [dir] }
}

/** Follow only the chosen importer's production graph. A snapshot has its own
 * peer edges, even when two snapshots share the same registry archive. */
export function workspacePins(
  plan: LockedWorkspace,
  path: string,
  cpu = 'x64',
  libc = 'glibc',
): Map<string, ProductionPackage> {
  const {
    locked,
    pnpm: { layout, document },
  } = plan
  const importers = mapping(document.get('importers'))
  const packages = mapping(document.get('packages'))
  const provided = peerProviders(plan.pnpm, plan.resolveFromRoot)
  const archives = new Map<string, ProductionPackage>()
  const pending = new Map([[path, { entry: importers.get(path), owner: path }]])
  function enqueue(key: string, optionalPackage: boolean) {
    if (pending.has(key)) {
      return
    }
    if (!layout.graph.has(key)) {
      throw new Error(`Missing pnpm snapshot for ${key}.`)
    }
    const id = layout.identity(key)
    if (!compatible(mapping(packages.get(id)), cpu, libc)) {
      if (optionalPackage) {
        return
      }
      throw new Error(`Unsupported Linux ${cpu} package: ${id}.`)
    }
    pending.set(key, { entry: layout.graph.get(key), owner: '.' })
    if (!archives.has(id)) {
      archives.set(id, archive(locked, id, archives.size))
    }
  }
  for (const [parent, { entry, owner }] of pending) {
    const excluded = importers.has(parent) ? plan.externalPeers(parent) : undefined
    const metadata = mapping(packages.get(layout.identity(parent)))
    const peers = mapping(metadata.get('peerDependenciesMeta'))
    for (const section of runtime) {
      for (const [name, value] of mapping(mapping(entry).get(section))) {
        const version = resolvedVersion(value)
        if (version === null || !version) {
          throw new Error(`Missing pnpm version for ${name}.`)
        }
        if (version.startsWith('link:') && excluded?.has(name) === true) {
          continue
        }
        if (version.startsWith('link:')) {
          const linked = workspaceLink(owner, version, (dir) => importers.has(dir))
          pending.set(linked, { entry: importers.get(linked), owner: linked })
          continue
        }
        const key = layout.key(name, version)
        if (
          mapping(peers.get(name)).get('optional') === 'true' &&
          mapping(metadata.get('peerDependencies')).has(name) &&
          provided(parent, key)
        ) {
          continue
        }
        enqueue(key, section === 'optionalDependencies')
      }
    }
  }
  return archives
}

/** The root package's runtime dependencies. Defaults to the build guest platform. Undefined for a
 * lockfile that Bomscan cannot follow. */
export function libraryPins(
  files: ReadonlyMap<string, Uint8Array>,
  cpu = 'arm64',
  libc = 'musl',
): Map<string, ProductionPackage> | undefined {
  const workspace = lockedWorkspace(files)
  // The build guest also rejects a lockfile with configuration dependencies.
  if (
    !workspace ||
    CONFIG_DEPENDENCIES.test(new TextDecoder().decode(files.get('pnpm-lock.yaml')))
  ) {
    return undefined
  }
  const importers = mapping(workspace.pnpm.document.get('importers'))
  function externalPeers(path: string) {
    const file = path === '.' ? 'package.json' : `${path}/package.json`
    if (!files.has(file)) {
      throw new Error(`Missing pnpm workspace manifest: ${file}.`)
    }
    const manifest = packageAt(files, file)
    const importer = mapping(importers.get(path))
    for (const section of runtime) {
      for (const name of optional(manifest.get(section), fields)?.keys() ?? []) {
        if (!runtime.some((key) => mapping(importer.get(key)).has(name))) {
          throw new Error(`Missing pnpm runtime dependency ${name} for ${file}.`)
        }
      }
    }
    return peersOf(manifest)
  }
  return workspacePins({ ...workspace, externalPeers }, '.', cpu, libc)
}
