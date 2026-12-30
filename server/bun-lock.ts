/*
 * Walk the bun.lock dependency graph to tell which packages each workspace needs at runtime
 * and which it needs only for development.
 */
import type { Scope } from '@visorian/bomscan-matching'

type Fields = ReadonlyMap<string, unknown>
/** A walk's next step: the package key it starts from and the dependency name it needs. */
type Step = readonly [from: string, name: string]

// A scoped package name takes two path segments of a nested key.
const SCOPED = 2
const PACKAGE_MANIFEST = 2
const TRAILING_COMMA = /,(?<end>\s*[}\]])/gu
const WORKSPACE_SPEC = /@workspace:(?<path>.+)$/u

const fieldsOf = (value: unknown): Fields =>
  new Map(
    typeof value === 'object' && value !== null && !Array.isArray(value)
      ? Object.entries(value)
      : [],
  )

const listOf = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : [])

/** The JSON of a bun.lock, which allows trailing commas. */
function parseLock(lockfile: string): Fields {
  const parsed: unknown = JSON.parse(lockfile.replaceAll(TRAILING_COMMA, '$<end>'))
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new TypeError('A bun.lock must hold a JSON object.')
  }
  return fieldsOf(parsed)
}

/** A package's name and version from its bun.lock spec, such as `@scope/name@1.2.3`. */
function specOf(spec: unknown): { name: string; version: string } | null {
  // A scoped name starts with @, so the version follows the last one.
  const at = typeof spec === 'string' ? spec.lastIndexOf('@') : -1
  if (typeof spec !== 'string' || at <= 0) {
    return null
  }
  return { name: spec.slice(0, at), version: spec.slice(at + 1) }
}

/** What a manifest needs installed to run: its dependencies, optional ones and required peers. */
function runtimeNames(manifest: unknown): string[] {
  const data = fieldsOf(manifest)
  const optionalPeers = new Set(listOf(data.get('optionalPeers')).map(String))
  return [
    ...fieldsOf(data.get('dependencies')).keys(),
    ...fieldsOf(data.get('optionalDependencies')).keys(),
    ...[...fieldsOf(data.get('peerDependencies')).keys()].filter(
      (name) => !optionalPeers.has(name),
    ),
  ]
}

/** The key one level up from a nested package key: `a/@scope/b` becomes `a`. */
function parentKey(key: string): string {
  const parts = key.split('/')
  return parts.slice(0, parts.at(-SCOPED)?.startsWith('@') === true ? -SCOPED : -1).join('/')
}

/** The package a dependency of `from` installs: its nearest nested copy, else the hoisted one. */
function resolve(keys: ReadonlySet<string>, from: string, name: string): string | null {
  for (let prefix = from; prefix !== ''; prefix = parentKey(prefix)) {
    if (keys.has(`${prefix}/${name}`)) {
      return `${prefix}/${name}`
    }
  }
  return keys.has(name) ? name : null
}

/** The parsed parts of a bun.lock the walk reads. */
interface Graph {
  readonly packages: Fields
  readonly workspaces: Fields
  readonly keys: ReadonlySet<string>
}

function graphOf(lockfile: string): Graph {
  const lock = parseLock(lockfile)
  const packages = fieldsOf(lock.get('packages'))
  return {
    keys: new Set(packages.keys()),
    packages,
    workspaces: fieldsOf(lock.get('workspaces')),
  }
}

/** Resolve an import at its Bun package key. Only the default registry can
 * supply tarballs to the browser. A workspace directory is not a package key. */
export function bunRegistry(
  lockfile: string,
): (
  directory: string,
  parent: string | undefined,
  name: string,
) => { version: string; integrity: string; context: string; manifest: Fields } | null {
  const graph = graphOf(lockfile)
  return (directory, parent, name) => {
    const workspace = directory && fieldsOf(graph.workspaces.get(directory)).get('name')
    const from = parent ?? workspace
    if (typeof from !== 'string') {
      return null
    }
    // A hoisted dev dependency is not linked into an isolated production package.
    if (parent !== undefined) {
      const manifest = fieldsOf(listOf(graph.packages.get(parent))[PACKAGE_MANIFEST])
      const linked = ['dependencies', 'optionalDependencies', 'peerDependencies'].some((field) =>
        fieldsOf(manifest.get(field)).has(name),
      )
      if (!linked) {
        return null
      }
    }
    const key = resolve(graph.keys, from, name)
    if (key === null) {
      return null
    }
    const [spec, registry, manifest, integrity] = listOf(graph.packages.get(key))
    const pkg = specOf(spec)
    if (pkg?.name !== name || registry !== '' || typeof integrity !== 'string') {
      return null
    }
    return { version: pkg.version, integrity, context: key, manifest: fieldsOf(manifest) }
  }
}

/** The first steps of a workspace's walk: each named dependency, resolved from the workspace. */
function stepsOf(workspace: unknown, names: readonly string[]): Step[] {
  const name = fieldsOf(workspace).get('name')
  return names.map((dependency) => [typeof name === 'string' ? name : '', dependency] as const)
}

/**
 * Each `name@version` the walk from `start` reaches at runtime. A workspace package it reaches
 * continues with that workspace's own runtime dependencies and is not itself counted.
 */
function reach(graph: Graph, start: readonly Step[]): Set<string> {
  const pending = [...start]
  const seen = new Set<string>()
  const runtime = new Set<string>()
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const key = resolve(graph.keys, ...next)
    if (key !== null && !seen.has(key)) {
      seen.add(key)
      const [spec, , manifest] = listOf(graph.packages.get(key))
      const workspace = WORKSPACE_SPEC.exec(String(spec))?.groups?.['path']
      const parsed = specOf(spec)
      if (workspace === undefined && parsed !== null) {
        runtime.add(`${parsed.name}@${parsed.version}`)
      }
      const needs = workspace === undefined ? manifest : graph.workspaces.get(workspace)
      pending.push(...runtimeNames(needs).map((dependency) => [key, dependency] as const))
    }
  }
  return runtime
}

/**
 * Each `name@version` some workspace needs at runtime: what the dependencies of any workspace
 * reach, as against packages only devDependencies bring in.
 */
function runtimePackages(lockfile: string): Set<string> {
  const graph = graphOf(lockfile)
  return reach(
    graph,
    [...graph.workspaces.values()].flatMap((workspace) =>
      stepsOf(workspace, runtimeNames(workspace)),
    ),
  )
}

/**
 * For each `name@version`, the workspaces that install it, by path relative to the lockfile (the
 * root is ''), and whether each needs it at runtime or only for development.
 */
function workspaceScopes(lockfile: string): Map<string, Map<string, Scope>> {
  const graph = graphOf(lockfile)
  const scopes = new Map<string, Map<string, Scope>>()
  for (const [path, workspace] of graph.workspaces) {
    const runtime = runtimeNames(workspace)
    const development = [...fieldsOf(fieldsOf(workspace).get('devDependencies')).keys()]
    const needed = reach(graph, stepsOf(workspace, runtime))
    const installed = reach(graph, stepsOf(workspace, [...runtime, ...development]))
    for (const spec of installed) {
      const found = scopes.get(spec) ?? new Map<string, Scope>()
      found.set(path, needed.has(spec) ? 'runtime' : 'dev')
      scopes.set(spec, found)
    }
  }
  return scopes
}

/** A peer can also be a normal or dev dependency. Keep its resolved identity separately. */
function bunPeers(content: string): Set<string> {
  const peers = new Set<string>()
  let graph: Graph
  try {
    graph = graphOf(content)
  } catch {
    return peers
  }
  function collect(from: string, manifest: unknown): void {
    for (const name of fieldsOf(fieldsOf(manifest).get('peerDependencies')).keys()) {
      const key = resolve(graph.keys, from, name)
      if (key !== null) {
        const [spec] = listOf(graph.packages.get(key))
        if (typeof spec === 'string' && !WORKSPACE_SPEC.test(spec)) {
          peers.add(spec)
        }
      }
    }
  }
  for (const workspace of graph.workspaces.values()) {
    const name = fieldsOf(workspace).get('name')
    collect(typeof name === 'string' ? name : '', workspace)
  }
  for (const [key, tuple] of graph.packages) {
    collect(key, listOf(tuple)[PACKAGE_MANIFEST])
  }
  return peers
}

/** Every dependency a manifest installs, development and optional peers included. */
function installedNames(manifest: unknown): string[] {
  const data = fieldsOf(manifest)
  return [
    ...new Set([
      ...fieldsOf(data.get('dependencies')).keys(),
      ...fieldsOf(data.get('devDependencies')).keys(),
      ...fieldsOf(data.get('optionalDependencies')).keys(),
      ...fieldsOf(data.get('peerDependencies')).keys(),
    ]),
  ]
}

/** The manifest a workspace path names, relative to the lockfile. */
function manifestOf(path: string): string {
  return path === '' ? 'package.json' : `${path}/package.json`
}

/**
 * The shortest path from a workspace manifest to each package key, as `[manifest, name@version,
 * …]`, walking every dependency each package or workspace installs.
 */
function shortestPaths(graph: Graph): Map<string, readonly string[]> {
  const paths = new Map<string, readonly string[]>()
  const queue: (readonly [Step, readonly string[]])[] = [...graph.workspaces].flatMap(
    ([path, workspace]) =>
      stepsOf(workspace, installedNames(workspace)).map(
        (step) => [step, [manifestOf(path)]] as const,
      ),
  )
  // The loop also visits what it appends, breadth first.
  for (const [step, before] of queue) {
    const key = resolve(graph.keys, ...step)
    if (key !== null && !paths.has(key)) {
      const [spec, , manifest] = listOf(graph.packages.get(key))
      const workspace = WORKSPACE_SPEC.exec(String(spec))?.groups?.['path']
      const parsed = specOf(spec)
      const path =
        workspace === undefined && parsed !== null
          ? [...before, `${parsed.name}@${parsed.version}`]
          : [manifestOf(workspace ?? '')]
      paths.set(key, path)
      const needs = workspace === undefined ? manifest : graph.workspaces.get(workspace)
      queue.push(...installedNames(needs).map((name) => [[key, name] as const, path] as const))
    }
  }
  return paths
}

/**
 * For each dependent `name@version`, the shortest chain from a workspace manifest through it to
 * `target` (`name@version`): what a person follows from a direct dependency to the package.
 * Dependents the lockfile doesn't install are left out.
 */
function dependencyChains(
  lockfile: string,
  target: string,
  dependents: readonly string[],
): Map<string, readonly string[]> {
  const paths = [...shortestPaths(graphOf(lockfile)).values()]
  const chains = new Map<string, readonly string[]>()
  for (const dependent of dependents) {
    const found = paths
      .filter((path) => path.at(-1) === dependent)
      .toSorted((left, right) => left.length - right.length)[0]
    if (found !== undefined) {
      chains.set(dependent, [...found, target])
    }
  }
  return chains
}

/** The workspace paths a bun.lock names, relative to it, and the patch files it applies. */
function lockLayout(lockfile: string): { workspaces: string[]; patches: string[] } {
  const lock = parseLock(lockfile)
  return {
    patches: [...fieldsOf(lock.get('patchedDependencies')).values()].filter(
      (patch): patch is string => typeof patch === 'string',
    ),
    workspaces: [...fieldsOf(lock.get('workspaces')).keys()],
  }
}

/** Each workspace path a bun.lock names, relative to it, with the package name its manifest gives. */
function workspaceNames(lockfile: string): Map<string, string | null> {
  return new Map(
    [...fieldsOf(parseLock(lockfile).get('workspaces'))].map(([path, workspace]) => {
      const name = fieldsOf(workspace).get('name')
      return [path, typeof name === 'string' ? name : null]
    }),
  )
}

/** Include installed peers and optional packages even when no workspace imports them directly. */
function bunPackages(content: string): Set<string> {
  const installed = new Set<string>()
  for (const entry of graphOf(content).packages.values()) {
    const spec = listOf(entry)[0]
    if (typeof spec === 'string' && !WORKSPACE_SPEC.test(spec)) {
      installed.add(spec)
    }
  }
  return installed
}

export {
  bunPackages,
  bunPeers,
  dependencyChains,
  lockLayout,
  runtimePackages,
  workspaceNames,
  workspaceScopes,
}
