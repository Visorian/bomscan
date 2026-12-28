import { mapping, peerProviders, resolvedVersion } from '../../server/pnpm-lock.ts'
import { fields, optional } from '../../shared/json.ts'
import { WORKSPACE } from './javascript-entries.ts'
import { lockedPackages, PACKAGE, packageAt, registryPin } from './javascript-npm.ts'
import type { Registry } from './javascript-npm.ts'
import { compatible, pnpmPath, workspaceLink } from './pnpm-lock.ts'
import type { ProductionPackage } from './production-files.ts'

export interface WorkspaceOption {
  name: string
  path: string
}

export interface WorkspacePlan {
  options: WorkspaceOption[]
  externalPeers: Map<string, Set<string>>
  resolveFromRoot: boolean
  locked: Registry
  pnpm: NonNullable<Registry['pnpm']>
}

const NO_ROOT_PEERS = /^resolvePeersFromWorkspaceRoot:[ \t]*false[ \t]*(?:#.*)?$/mu
const order = new Intl.Collator('en')
const runtime = ['dependencies', 'optionalDependencies']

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
  const locked = lockedPackages(files)
  const pnpm = locked.pnpm
  if (pnpm?.document.get('lockfileVersion') !== '9.0' || pnpm.document.has('patchedDependencies')) {
    return undefined
  }
  const options: WorkspaceOption[] = []
  const externalPeers = new Map<string, Set<string>>()
  for (const [path, importer] of mapping(pnpm.document.get('importers'))) {
    // Importers are pnpm's resolved workspace members, including nonstandard directories.
    const file = path === '.' ? 'package.json' : `${path}/package.json`
    if (
      (mode === 'fallback' ? path === '.' || pnpmPath(path) : WORKSPACE.test(file)) &&
      files.has(file) &&
      runtime.some((section) => mapping(mapping(importer).get(section)).size > 0)
    ) {
      const manifest = packageAt(files, file)
      const name = manifest.get('name')
      // Auto-installed peers appear under dependencies in the lock. A link
      // to the host app is not a request to install its entire workspace.
      const peers = new Set(optional(manifest.get('peerDependencies'), fields)?.keys())
      for (const section of runtime) {
        for (const dependency of optional(manifest.get(section), fields)?.keys() ?? []) {
          peers.delete(dependency)
        }
      }
      externalPeers.set(path, peers)
      if (typeof name === 'string' && PACKAGE.test(name)) {
        options.push({ name, path })
      }
    }
  }
  options.sort((a, b) => order.compare(a.name, b.name))
  const resolveFromRoot = !NO_ROOT_PEERS.test(
    new TextDecoder().decode(files.get('pnpm-workspace.yaml')),
  )
  return options.length > 1 ? { options, locked, pnpm, externalPeers, resolveFromRoot } : undefined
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
export function workspacePins(plan: WorkspacePlan, path: string): Map<string, ProductionPackage> {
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
    if (!compatible(mapping(packages.get(id)), 'x64', 'glibc')) {
      if (optionalPackage) {
        return
      }
      throw new Error(`Unsupported Linux x64 package: ${id}.`)
    }
    pending.set(key, { entry: layout.graph.get(key), owner: '.' })
    if (!archives.has(id)) {
      archives.set(id, archive(locked, id, archives.size))
    }
  }
  for (const [parent, { entry, owner }] of pending) {
    const metadata = mapping(packages.get(layout.identity(parent)))
    const peers = mapping(metadata.get('peerDependenciesMeta'))
    for (const section of runtime) {
      for (const [name, value] of mapping(mapping(entry).get(section))) {
        const version = resolvedVersion(value)
        if (version === null || !version) {
          throw new Error(`Missing pnpm version for ${name}.`)
        }
        if (version.startsWith('link:') && plan.externalPeers.get(owner)?.has(name) === true) {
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
