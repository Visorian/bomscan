import { compareVersions, parseRange } from '../../packages/matching/src/version-range.ts'
import { bunRegistry } from '../../server/bun-lock.ts'
import { mapping, readLayout, withoutPeers } from '../../server/pnpm-lock.ts'
import { array, fields, optional, parse, string } from '../../shared/json.ts'
import { pnpmLockMainText } from './pnpm-lock.ts'
import { parseYarnLock } from './yarn-lock.ts'

export type Manifest = ReadonlyMap<string, unknown>
type Files = ReadonlyMap<string, Uint8Array>
interface Release {
  readonly version: string
  readonly integrity: string
  readonly pnpm?: boolean
}

const npm = 'https://registry.npmjs.org'
const MAX_WALK = 1500
const decoder = new TextDecoder()
const VERSION = /^\d+\.\d+\.\d+(?:-[\da-z.-]+)?(?:\+[\da-z.-]+)?$/iu
const PARTIAL = /^(?<parts>\d+(?:\.\d+)?)(?:\.[*x]){0,2}$/iu
const HASH = /^sha512-(?<hash>[a-zA-Z0-9+/]{86}==)$/u
const YARN_V1 = /#\s*yarn lockfile v1\b/u
export const PACKAGE = /^(?:@[a-z\d][a-z\d._-]*\/)?[a-z\d][a-z\d._-]*$/iu

function supports(constraint: unknown, platform: string) {
  if (constraint === undefined) {
    return true
  }
  const choices =
    typeof constraint === 'string' ? [constraint] : array(constraint).map((item) => string(item))
  return (
    (choices.length === 1 && choices[0] === 'any') ||
    (!choices.includes(`!${platform}`) &&
      (choices.includes(platform) || choices.every((choice) => choice.startsWith('!'))))
  )
}

export function supportsGuest(pkg: Manifest): boolean {
  return (
    supports(pkg.get('os'), 'linux') &&
    supports(pkg.get('cpu'), 'arm64') &&
    supports(pkg.get('libc'), 'musl')
  )
}

export function packageAt(files: Files, path: string): Manifest {
  const raw = files.get(path)
  return raw ? fields(parse(decoder.decode(raw))) : new Map()
}

/** A published library. Its generated files can leave runtime dependencies external. */
export function publicLibrary(root: Manifest): boolean {
  return root.get('private') !== true && libraryEntry(root)
}

/** Whether other code imports the package instead of starting it. */
export function libraryEntry(root: Manifest): boolean {
  return (
    optional(root.get('scripts'), fields)?.has('start') !== true &&
    ['exports', 'module', 'main'].some((key) => root.has(key))
  )
}

export function requirement(manifest: Manifest, name: string): string | null {
  for (const section of [
    'dependencies',
    'optionalDependencies',
    'peerDependencies',
    'devDependencies',
  ]) {
    const range = optional(manifest.get(section), fields)?.get(name)
    if (typeof range === 'string') {
      return range
    }
  }
  return null
}

export type Registry = Map<string, Release[]> & {
  pnpm?: ReturnType<typeof readLayout>
  npm?: Map<string, Release>
  bun?: ReturnType<typeof bunRegistry>
  /** The project has no lockfile, so its manifest alone decides what an install selects. */
  unlocked?: boolean
}
const LOCKFILES = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
]
const NODE_MODULES = /^(?:.*\/)?node_modules\/(?<name>(?:@[^/]+\/)?[^/]+)$/u
// Only package records in the block-style packages section emitted by pnpm v6 and v9.
const PNPM_PACKAGES = /^packages:\r?\n(?<body>(?:[ \t].*\r?\n|\r?\n)*)/mu
const PNPM_ENTRY =
  /^ {2}['"]?\/?(?<name>(?:@[^/\s]+\/)?[^@\s]+)@(?<version>[^'"(\s:]+)(?:\(.*\))?['"]?:\r?\n {4}resolution: \{[^}\r\n]*?integrity: (?<sri>[^,}\s]+)/gmu

/** Only registry names, versions and integrity are used. Never fetch a lockfile URL. */
export function lockedPackages(files: Files): Registry {
  const locked: Registry = new Map()
  locked.unlocked = !LOCKFILES.some((path) => files.has(path))
  function record(name: string, release: Release): void {
    const candidates = locked.get(name) ?? []
    candidates.push(release)
    locked.set(name, candidates)
  }
  const packages = packageAt(files, 'package-lock.json').get('packages')
  if (packages !== undefined) {
    locked.npm = new Map()
    for (const [path, entry] of fields(packages)) {
      const name = NODE_MODULES.exec(path)?.groups?.['name']
      const data = fields(entry)
      if (name !== undefined && data.has('version') && !data.has('link')) {
        const release = {
          version: string(data.get('version')),
          integrity: string(data.get('integrity') ?? ''),
        }
        locked.npm.set(path, release)
        record(name, release)
      }
    }
  }
  const yaml = files.get('pnpm-lock.yaml')
  if (yaml) {
    const main = pnpmLockMainText(decoder.decode(yaml))
    locked.pnpm = readLayout(main)
    const text = PNPM_PACKAGES.exec(main)?.groups?.['body'] ?? ''
    for (const entry of text.matchAll(PNPM_ENTRY)) {
      const { name, version, sri } = entry.groups ?? {}
      if (name !== undefined && version !== undefined && sri !== undefined) {
        record(name, { version, integrity: sri, pnpm: true })
      }
    }
  }
  const yarn = files.get('yarn.lock')
  if (yarn && !yaml && !files.has('package-lock.json')) {
    const text = decoder.decode(yarn)
    if (YARN_V1.test(text)) {
      for (const entry of parseYarnLock(text).entries) {
        if (entry.version && entry.integrity) {
          record(entry.name, { version: entry.version, integrity: entry.integrity })
        }
      }
    }
  }
  const bun = files.get('bun.lock')
  if (bun && !yaml && !yarn && !files.has('package-lock.json')) {
    locked.bun = bunRegistry(decoder.decode(bun))
  }
  return locked
}

const PRERELEASE = /^(?<base>\d+\.\d+\.\d+)-/u
const PRERELEASE_BOUND = /(?:^|[\s,<>=^~])v?(?<base>\d+\.\d+\.\d+)-/giu

function newest(releases: Release[], spec: string) {
  // npm only admits a prerelease when its own comparator set names a
  // prerelease with the same major, minor and patch.
  const ranges = spec.split('||').map((set) => {
    const parts = PARTIAL.exec(set.trim())?.groups?.['parts']
    const accepts = parseRange(parts === undefined ? set : `~${parts}`)
    const bases = new Set(
      [...set.matchAll(PRERELEASE_BOUND)].map((match) => match.groups?.['base']),
    )
    return (version: string) => {
      const base = PRERELEASE.exec(version)?.groups?.['base']
      return (base === undefined || bases.has(base)) && accepts(version) === true
    }
  })
  return releases
    .filter(({ version }) => VERSION.test(version) && ranges.some((accepts) => accepts(version)))
    .toSorted((a, b) => compareVersions(b.version, a.version) ?? 0)
    .at(0)
}

/** The registry's manifest of the newest version in the range. */
async function fromRegistry(name: string, spec: string): Promise<Manifest | undefined> {
  if (!PACKAGE.test(name)) {
    throw new Error(`Unsupported package name: ${name}.`)
  }
  const response = await fetch(`${npm}/${name}`, {
    credentials: 'omit',
    headers: { Accept: 'application/vnd.npm.install-v1+json' },
  })
  if (!response.ok) {
    throw new Error(`The npm registry returned ${String(response.status)} for ${name}.`)
  }
  const metadata = fields(parse(await response.text()))
  const tag = optional(metadata.get('dist-tags'), fields)?.get(spec)
  const versions = fields(metadata.get('versions'))
  const release = newest(
    [...versions.keys()].map((version) => ({ version, integrity: '' })),
    typeof tag === 'string' ? tag : spec,
  )
  return release && fields(versions.get(release.version))
}

function published(manifest: Manifest): Release {
  return {
    version: string(manifest.get('version')),
    integrity: string(fields(manifest.get('dist')).get('integrity')),
  }
}

const ALIAS = /^npm:(?<name>(?:@[^/@]+\/)?[^@]+)(?:@(?<spec>.+))?$/u

async function aliased(name: string, spec: string) {
  const alias = ALIAS.exec(spec)?.groups
  const manifest = await fromRegistry(
    alias?.['name'] ?? name,
    alias ? (alias['spec'] ?? '*') : spec,
  )
  if (!manifest) {
    throw new Error(`Cannot resolve ${name}@${spec}.`)
  }
  return manifest
}

export function optionalPeer(manifest: Manifest, name: string): boolean {
  const meta = optional(optional(manifest.get('peerDependenciesMeta'), fields)?.get(name), fields)
  return meta?.get('optional') === true
}

// Bun places the dependencies of a package in this order, sorted by name in each section.
const PLACED = ['optionalDependencies', 'dependencies']

function requests(manifest: Manifest, sections: readonly string[]) {
  const bundled = manifest.get('bundleDependencies')
  const names = new Map<string, string>()
  for (const section of sections) {
    const entries = [...(optional(manifest.get(section), fields) ?? [])]
    for (const [name, spec] of entries.toSorted(([a], [b]) => (a < b ? -1 : 1))) {
      if (!names.has(name) && !(Array.isArray(bundled) && bundled.includes(name))) {
        names.set(name, string(spec))
      }
    }
  }
  return names
}

async function manifestsOf(entries: readonly (readonly [string, string])[]) {
  const manifests: Manifest[] = []
  const queue = entries.entries()
  async function next() {
    for (const [i, [name, spec]] of queue) {
      // oxlint-disable-next-line no-await-in-loop -- limit concurrent registry requests.
      manifests[i] = await aliased(name, spec)
    }
  }
  await Promise.all(Array.from({ length: Math.min(entries.length, 16) }, next))
  return manifests
}

/** Every dependency of a project without a lockfile, breadth first. The first request for a name
 * decides the version in the root node_modules, development dependencies included. */
async function* hoisted(root: Manifest): AsyncGenerator<readonly [string, string]> {
  if (['workspaces', 'overrides', 'resolutions'].some((field) => root.has(field))) {
    throw new Error('Workspaces and overrides need a lockfile.')
  }
  const names = new Set<string>()
  const seen = new Set<string>()
  const peers = new Map<string, string>()
  let level = [root]
  for (;;) {
    const sections = level[0] === root ? ['devDependencies', ...PLACED] : PLACED
    let entries = level.flatMap((manifest) => [...requests(manifest, sections)])
    for (const manifest of level) {
      for (const [name, spec] of requests(manifest, ['peerDependencies'])) {
        if (!peers.has(name) && !optionalPeer(manifest, name)) {
          peers.set(name, spec)
        }
      }
    }
    // A required peer adds a package only if nothing else provides one.
    if (entries.length === 0) {
      entries = [...peers].filter(([name]) => !names.has(name))
      peers.clear()
    }
    if (entries.length === 0) {
      return
    }
    const added: (readonly [string, string])[] = []
    for (const entry of entries) {
      const id = entry.join('@')
      if (!seen.has(id)) {
        seen.add(id)
        if (seen.size > MAX_WALK) {
          throw new Error(`The project has more than ${String(MAX_WALK)} dependencies.`)
        }
        names.add(entry[0])
        added.push(entry)
        yield entry
      }
    }
    // oxlint-disable-next-line no-await-in-loop -- each level declares the next one.
    level = await manifestsOf(added)
  }
}

export interface PackagePin {
  readonly context?: string
  readonly version: string
  readonly url: string
  readonly sha512: string
}

// Importers record the exact selection, including peer context and overrides
// that replaced a catalog reference with a different specifier.
function pnpmImporter(
  locked: Registry,
  directory: string,
  name: string,
  spec: string,
): string | undefined {
  const document = locked.pnpm?.document
  if (!document) {
    return undefined
  }
  const importer = mapping(mapping(document.get('importers')).get(directory || '.'))
  const override = mapping(document.get('overrides')).get(name)
  for (const section of ['dependencies', 'optionalDependencies', 'devDependencies']) {
    const entry = mapping(mapping(importer.get(section)).get(name))
    const specifier = entry.get('specifier')
    const version = entry.get('version')
    if (
      typeof version === 'string' &&
      typeof specifier === 'string' &&
      (specifier === spec || specifier === override)
    ) {
      return version
    }
  }
  return undefined
}

// A guarded import may be installed only where the lock actually puts it.
// npm records physical paths. pnpm distinguishes peer sets in snapshot keys.
export function lockedDependency(
  locked: Registry,
  directory: string,
  context: string | undefined,
  name: string,
  spec: string,
): PackagePin | undefined {
  if (locked.bun) {
    // Bun already applied overrides when it selected this physical package.
    const pin = locked.bun(directory, context, name)
    return pin && supportsGuest(pin.manifest)
      ? { ...registryPin(name, pin.version, pin.integrity), context: pin.context }
      : undefined
  }
  if (locked.pnpm) {
    const { layout } = locked.pnpm
    let ref
    if (context === undefined) {
      ref = pnpmImporter(locked, directory, name, spec)
    } else {
      const parent = mapping(layout.graph.get(context))
      ref =
        mapping(parent.get('dependencies')).get(name) ??
        mapping(parent.get('optionalDependencies')).get(name)
    }
    if (typeof ref === 'string') {
      const key = layout.key(name, ref)
      const version = withoutPeers(ref)
      const release = locked.get(name)?.find((pin) => pin.pnpm === true && pin.version === version)
      if (release && layout.graph.has(key)) {
        return { ...registryPin(name, version, release.integrity), context: key }
      }
    }
  } else if (locked.npm && !spec.startsWith('catalog:')) {
    let path = context ?? directory
    for (;;) {
      const key = path ? `${path}/node_modules/${name}` : `node_modules/${name}`
      const release = locked.npm.get(key)
      if (release) {
        if (!newest([release], spec)) {
          break
        }
        return { ...registryPin(name, release.version, release.integrity), context: key }
      }
      if (!path) {
        break
      }
      path = path.slice(0, Math.max(0, path.lastIndexOf('/')))
    }
  }
  return undefined
}

export async function resolvePackage(
  locked: Registry,
  name: string,
  spec: string,
  directory = '',
  parent?: string,
): Promise<PackagePin> {
  if (!PACKAGE.test(name)) {
    throw new Error(`Unsupported package name: ${name}.`)
  }
  const selected = lockedDependency(locked, directory, parent, name, spec)
  if (selected) {
    return selected
  }
  if (locked.bun) {
    throw new Error(`Missing Bun registry pin for ${name}@${spec}.`)
  }
  const pins = locked.get(name)
  let release: Release | undefined
  if (!spec.startsWith('catalog:')) {
    const manifest = pins ? undefined : await fromRegistry(name, spec)
    release = pins ? newest(pins, spec) : manifest && published(manifest)
  }
  if (!release) {
    throw new Error(`Cannot resolve ${name}@${spec}${pins ? ' in the lockfile' : ''}.`)
  }
  return registryPin(name, release.version, release.integrity)
}

export function registryPin(name: string, version: string, integrity: string): PackagePin {
  if (!PACKAGE.test(name) || !VERSION.test(version)) {
    throw new Error(`Invalid npm package: ${name}@${version}.`)
  }
  const sha512 = HASH.exec(integrity)?.groups?.['hash']
  if (sha512 === undefined) {
    throw new Error(`Missing SHA-512 integrity for ${name}@${version}.`)
  }
  const filename = name.slice(name.lastIndexOf('/') + 1)
  return { version, sha512, url: `${npm}/${name}/-/${filename}-${version}.tgz` }
}

export class AbsentOptionalPackage extends Error {}

/** The newest version in a range, unless it excludes the build guest. */
export async function guestPackage(name: string, spec: string): Promise<PackagePin> {
  const manifest = await fromRegistry(name, spec)
  if (!manifest) {
    throw new Error(`Cannot resolve ${name}@${spec}.`)
  }
  if (!supportsGuest(manifest)) {
    throw new AbsentOptionalPackage(`No version of ${name}@${spec} runs in the build guest.`)
  }
  const { version, integrity } = published(manifest)
  return registryPin(name, version, integrity)
}

/** Finds what an install without a lockfile puts in the root node_modules. Later calls continue
 * the same walk, so names that nothing provides cost one walk in total. */
export function rootPackages(root: Manifest): (name: string) => Promise<PackagePin> {
  const walk = hoisted(root)
  const specs = new Map<string, string>()
  let last: Promise<unknown> = Promise.resolve()
  async function find(name: string, before: Promise<unknown>) {
    await before
    while (!specs.has(name)) {
      // oxlint-disable-next-line no-await-in-loop -- stop at the first request for the name.
      const step = await walk.next()
      if (step.done === true) {
        break
      }
      const [found, spec] = step.value
      specs.set(found, specs.get(found) ?? spec)
    }
    return specs.get(name)
  }
  return async (name) => {
    const found = find(name, last)
    // A failed generator closes. Preserve its error instead of treating later peers as absent.
    last = found
    const spec = await found
    if (spec === undefined) {
      throw new AbsentOptionalPackage('No dependency of the project installs it.')
    }
    return await guestPackage(name, spec)
  }
}
