import type { Scope } from '@visorian/bomscan-matching'

import { fields, optional, parse, string } from '../shared/json.ts'
/*
 * Runtime or dev for the packages of a pnpm-lock.yaml. osv-scanner reports no dependency groups for
 * pnpm, but the lockfile records them through its importers: each workspace's dependencies and
 * optionalDependencies are runtime, its devDependencies dev, and every package one of them reaches
 * through `snapshots` (v9) or `packages` (v6) inherits that scope.
 */

/** A mapping of the lockfile; sequences and flow values are kept as their text, unparsed. */
type Node = ReadonlyMap<string, Node | string>

// pnpm writes a restricted YAML: block mappings, block sequences of scalars, flow values on one line.
// A plain key can include colons (e.g. pkg@file:fixtures/pkg). Only a colon
// followed by whitespace or the end of the line separates the value.
const ENTRY = /^(?<key>'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^\s'"#].*?):(?:\s+(?<value>.*))?$/u
const RUNTIME = ['dependencies', 'optionalDependencies'] as const
const DEV = ['devDependencies'] as const
const V6_KEY_PREFIX = /^\//u
const DOCUMENT_START = /^---$/mu
const LINE_BREAK = /\r?\n/u
const BLOCK_SCALAR = /^[|>][-+\d]*$/u

function unquote(text: string): string {
  if (text.startsWith("'") && text.endsWith("'")) {
    return text.slice(1, -1).replaceAll("''", "'")
  }
  if (text.startsWith('"') && text.endsWith('"')) {
    return string(parse(text))
  }
  return text
}

/** Reads one YAML document of the shape pnpm writes; anything else throws. */
function readDocument(lines: readonly string[]): Node {
  const root = new Map<string, Node | string>()
  const stack: { indent: number; node: Map<string, Node | string> }[] = [{ indent: -1, node: root }]
  let text = Infinity
  for (const line of lines) {
    const content = line.trimStart()
    const indent = line.length - content.length
    // The lines of a multi-line value, such as a deprecation message, are no entries.
    if (content === '' || indent > text || content.startsWith('#')) {
      continue
    }
    text = Infinity
    while ((stack.at(-1)?.indent ?? -1) >= indent) {
      stack.pop()
    }
    const parent = stack.at(-1)
    if (parent === undefined) {
      throw new SyntaxError('pnpm-lock.yaml is indented inconsistently.')
    }
    if (content.startsWith('- ') || content === '-') {
      // Sequence items, such as transitivePeerDependencies, name no dependency.
      continue
    }
    const entry = ENTRY.exec(content)?.groups
    if (entry === undefined) {
      throw new SyntaxError(`pnpm-lock.yaml has a line this reader does not understand: ${content}`)
    }
    const key = unquote(entry['key'] ?? '')
    const value = entry['value']
    if (value === undefined || value === '') {
      const child = new Map<string, Node | string>()
      parent.node.set(key, child)
      stack.push({ indent, node: child })
    } else {
      text = BLOCK_SCALAR.test(value) ? indent : Infinity
      parent.node.set(key, unquote(value.trim()))
    }
  }
  return root
}

function mapping(value: Node | string | undefined): Node {
  return typeof value === 'object' ? value : new Map()
}

/** The version an importer entry resolves to: `{specifier, version}` from v6 on, or a plain value. */
export function resolvedVersion(value: Node | string): string | null {
  const version = typeof value === 'string' ? value : value.get('version')
  return typeof version === 'string' ? version : null
}

/** The part of a resolved version or key before its peer suffix: `1.0.0(react@18.0.0)`. */
function withoutPeers(text: string): string {
  const open = text.indexOf('(')
  return open === -1 ? text : text.slice(0, open)
}

interface Layout {
  /** Where packages and their dependencies are listed: `snapshots` from v9, `packages` in v6. */
  readonly graph: Node
  /** The package key a dependency's resolved version names. */
  readonly key: (name: string, version: string) => string
  /** The `name@version` of a package key, as osv-scanner reports the package. */
  readonly identity: (key: string) => string
}

function layoutOf(document: Node): Layout | null {
  const version = document.get('lockfileVersion')
  const major = typeof version === 'string' ? Math.trunc(Number(version)) : Number.NaN
  if (major === 9) {
    return {
      graph: mapping(document.get('snapshots')),
      identity: (key) => withoutPeers(key),
      // An alias resolves to the target's own `name@version`.
      key: (name, resolved) =>
        withoutPeers(resolved).includes('@') ? resolved : `${name}@${resolved}`,
    }
  }
  if (major === 6) {
    return {
      graph: mapping(document.get('packages')),
      identity: (key) => withoutPeers(key).replace(V6_KEY_PREFIX, ''),
      key: (name, resolved) => (resolved.startsWith('/') ? resolved : `/${name}@${resolved}`),
    }
  }
  return null
}

/** The importers: the workspaces in `importers`, or a v6 lockfile's single root workspace. */
function importersOf(document: Node): Map<string, Node> {
  const importers = document.get('importers')
  return typeof importers === 'object'
    ? new Map([...importers].map(([path, importer]) => [path, mapping(importer)]))
    : new Map([['.', document]])
}

/** Every package key reachable from `roots`, following each package's runtime dependencies. */
function reachable(layout: Layout, start: readonly string[]): Set<string> {
  const seen = new Set<string>()
  const pending = [...start]
  for (let key = pending.pop(); key !== undefined; key = pending.pop()) {
    if (seen.has(key)) {
      continue
    }
    seen.add(key)
    const entry = mapping(layout.graph.get(key))
    for (const group of RUNTIME) {
      for (const [name, value] of mapping(entry.get(group))) {
        const version = resolvedVersion(value)
        if (version !== null && !version.startsWith('link:')) {
          pending.push(layout.key(name, version))
        }
      }
    }
  }
  return seen
}

function rootKeys(layout: Layout, importers: readonly Node[], groups: readonly string[]): string[] {
  return importers.flatMap((importer) =>
    groups.flatMap((group) =>
      [...mapping(importer.get(group))].flatMap(([name, value]) => {
        const version = resolvedVersion(value)
        // A link is another workspace, which is an importer of its own.
        return version === null || version.startsWith('link:') ? [] : [layout.key(name, version)]
      }),
    ),
  )
}

// A long list of peer bindings is stored as one opaque suffix in pnpm v9.
const PEER_HASH = /\([\da-f]{32}\)$/iu

// When pnpm filters out dev dependencies, a resolved optional peer stays
// in the graph if any importer needs the parent without supplying that peer.
export function peerProviders(
  { document, layout }: { document: Node; layout: Layout },
  resolveFromRoot: boolean,
): (parent: string, target: string) => boolean {
  const importers = importersOf(document)
  const root = importers.get('.')
  const shared = new Set(resolveFromRoot && root ? rootKeys(layout, [root], DEV) : [])
  const direct = [...importers.values()].map(
    (item) => new Set(rootKeys(layout, [item], [...RUNTIME, ...DEV])),
  )
  return (parent, target) => {
    const id = layout.identity(target)
    if (!PEER_HASH.test(parent) && !parent.includes(`(${id})`) && !parent.includes(`(${target})`)) {
      return false
    }
    if (shared.has(target)) {
      return true
    }
    const others = new Set<string>()
    let listed = false
    for (const keys of direct) {
      if (keys.has(target)) {
        listed = true
      } else {
        for (const key of keys) {
          others.add(key)
        }
      }
    }
    return listed && !reachable(layout, [...others]).has(parent)
  }
}

function readLayout(content: string): { document: Node; layout: Layout } | null {
  let document: Node
  try {
    // pnpm puts configuration dependencies in a document of their own before the main one.
    const documents = content.split(DOCUMENT_START)
    document = readDocument((documents.at(-1) ?? '').split(LINE_BREAK))
  } catch {
    return null
  }
  const layout = layoutOf(document)
  return layout === null ? null : { document, layout }
}

/**
 * The scope of each `name@version` a pnpm-lock.yaml installs: runtime when any workspace needs it
 * to run, dev when only devDependencies bring it in. Null for a lockfile version this doesn't read
 * (it reads v6 and v9) or content it can't parse; a package it doesn't reach is absent.
 */
function pnpmScopes(content: string): Map<string, Scope> | null {
  const parsed = readLayout(content)
  if (parsed === null) {
    return null
  }
  const { document, layout } = parsed
  const importers = [...importersOf(document).values()]
  const runtime = reachable(layout, rootKeys(layout, importers, RUNTIME))
  const dev = reachable(layout, rootKeys(layout, importers, DEV))
  const scopes = new Map<string, Scope>()
  for (const key of dev) {
    scopes.set(layout.identity(key), 'dev')
  }
  for (const key of runtime) {
    scopes.set(layout.identity(key), 'runtime')
  }
  return scopes
}

/** Only importers with resolved packages need a manifest to distinguish auto-installed peers. */
function pnpmWorkspaces(content: string): string[] {
  const parsed = readLayout(content)
  if (parsed === null || parsed.layout.graph.size === 0) {
    return []
  }
  return [...importersOf(parsed.document)].flatMap(([path, importer]) =>
    rootKeys(parsed.layout, [importer], [...RUNTIME, ...DEV]).some((key) =>
      parsed.layout.graph.has(key),
    )
      ? [path]
      : [],
  )
}

/** pnpm folds auto-installed workspace peers into dependencies in the lockfile. */
function manifestPeers(content: string): string[] {
  try {
    return [...(optional(fields(parse(content)).get('peerDependencies'), fields)?.keys() ?? [])]
  } catch {
    // A malformed manifest gives no evidence about the installed packages.
    return []
  }
}

/** Match peer declarations to the version actually installed by that importer or snapshot. */
function pnpmPeers(
  content: string,
  manifests: ReadonlyMap<string, string> = new Map(),
): Set<string> {
  const peers = new Set<string>()
  const parsed = readLayout(content)
  if (parsed === null) {
    return peers
  }
  const { document, layout } = parsed
  const packages = mapping(document.get('packages'))
  function collect(names: Iterable<string>, resolved: Node): void {
    for (const name of names) {
      const entry =
        mapping(resolved.get('dependencies')).get(name) ??
        mapping(resolved.get('optionalDependencies')).get(name) ??
        mapping(resolved.get('devDependencies')).get(name)
      const version = entry === undefined ? null : resolvedVersion(entry)
      if (version !== null) {
        const key = layout.key(name, version)
        if (layout.graph.has(key)) {
          peers.add(layout.identity(key))
        }
      }
    }
  }
  for (const [path, importer] of importersOf(document)) {
    const manifest = manifests.get(path)
    if (manifest !== undefined) {
      collect(manifestPeers(manifest), importer)
    }
    collect(mapping(importer.get('peerDependencies')).keys(), importer)
  }
  for (const [key, snapshot] of layout.graph) {
    const manifest = packages.get(key) ?? packages.get(withoutPeers(key))
    collect(mapping(mapping(manifest).get('peerDependencies')).keys(), mapping(snapshot))
  }
  return peers
}

/** All installed versions including peers and optional packages, without duplicate peer sets. */
function pnpmPackages(content: string): Set<string> {
  const parsed = readLayout(content)
  if (!parsed) {
    throw new Error('Expected pnpm lockfile version 6 or 9.')
  }
  const { graph, identity } = parsed.layout
  return new Set([...graph.keys()].map((key) => identity(key)))
}

export {
  mapping,
  pnpmPackages,
  pnpmPeers,
  pnpmScopes,
  pnpmWorkspaces,
  readLayout,
  unquote,
  withoutPeers,
}
