import { parseRange } from '../../packages/matching/src/version-range.ts'
import { array, fields, optional, string } from '../../shared/json.ts'
import type { PackageSet } from './lock-inventory.ts'

const NAME = /^[\w-]+$/u
const VERSION = /^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/u
const SIMPLE_REQUIREMENT = /^(?:\d+(?:\.\d+){0,2}|=\d+\.\d+\.\d+)$/u
const LEADING_DOT = /^\.\//u
const TRAILING_SLASH = /\/$/u
const CRATES = 'registry+https://github.com/rust-lang/crates.io-index'

function lockedCrate(value: unknown) {
  const pkg = fields(value)
  const name = string(pkg.get('name'))
  const version = string(pkg.get('version'))
  if (!NAME.test(name) || !VERSION.test(version)) {
    throw new Error('Invalid package name or version in Cargo.lock.')
  }
  return {
    name,
    version,
    source: optional(pkg.get('source'), string),
    dependencies: array(pkg.get('dependencies') ?? []).map((edge) => string(edge)),
  }
}

type Crate = ReturnType<typeof lockedCrate>
type Table = ReadonlyMap<string, unknown>

// Cargo omits version and source when the shorter reference is unique. A path
// crate never gets a source qualifier, even when it shares a release with a registry.
function references(packages: Crate[]) {
  const index = new Map<string, Crate | null>()
  for (const pkg of packages) {
    const release = `${pkg.name} ${pkg.version}`
    index.set(pkg.name, index.has(pkg.name) ? null : pkg)
    if (pkg.source === null || index.get(release)?.source !== null) {
      index.set(release, pkg.source !== null && index.has(release) ? null : pkg)
    }
    if (pkg.source !== null) {
      index.set(`${release} (${pkg.source})`, pkg)
    }
  }
  return index
}

function declaration(value: unknown): Table {
  return typeof value === 'string' ? new Map([['version', value]]) : fields(value)
}

// Only exclude a dev edge when no other declaration could use it. Build scripts
// run during a release build, and cargo-auditable records their dependencies.
// Cargo treats bare version requirements as caret ranges. Keep both versions
// for ambiguous aliases or requirements outside this simple subset.
function production(manifest: Table, inherited: ReadonlyMap<string, Table>) {
  const dev = new Set<string>()
  const shipped = new Map<string, string | null>()
  for (const target of [
    manifest,
    ...Array.from(fields(manifest.get('target') ?? {}).values(), fields),
  ]) {
    for (const section of [
      'dependencies',
      'dev-dependencies',
      'build-dependencies',
      'dev_dependencies',
      'build_dependencies',
    ]) {
      for (const [alias, entry] of fields(target.get(section) ?? {})) {
        const local = declaration(entry)
        const spec = local.get('workspace') === true ? inherited.get(alias) : local
        if (!spec) {
          return null
        }
        const name = string(spec.get('package') ?? alias)
        if (section.startsWith('dev')) {
          dev.add(name)
        } else {
          const version = optional(spec.get('version'), string)
          shipped.set(name, shipped.has(name) ? null : version)
        }
      }
    }
  }
  return ({ name, version }: Crate) => {
    if (!dev.has(name)) {
      return true
    }
    const requirement = shipped.get(name)
    if (requirement === undefined) {
      return false
    }
    if (requirement === null || requirement.length > 64 || !SIMPLE_REQUIREMENT.test(requirement)) {
      return true
    }
    return (
      parseRange(requirement.startsWith('=') ? requirement : `^${requirement}`)(version) !== false
    )
  }
}

export function cargoPackages(lock: unknown, manifests: ReadonlyMap<string, unknown>): PackageSet {
  const data = fields(lock)
  if (data.get('version') !== 3 && data.get('version') !== 4) {
    throw new Error('Rust scans need Cargo.lock version 3 or 4.')
  }
  const packages = array(data.get('package')).map((value) => lockedCrate(value))
  const index = references(packages)
  const root = fields(manifests.get('Cargo.toml') ?? {})
  const workspace = fields(root.get('workspace') ?? {})
  const inherited = new Map(
    Array.from(fields(workspace.get('dependencies') ?? {}), ([alias, entry]) => [
      alias,
      declaration(entry),
    ]),
  )
  const sharedVersion = fields(workspace.get('package') ?? {}).get('version')
  const excluded = new Set(
    array(workspace.get('exclude') ?? []).map(
      (path) => `${string(path).replace(LEADING_DOT, '').replace(TRAILING_SLASH, '')}/Cargo.toml`,
    ),
  )
  const filters = new Map<Crate, ReturnType<typeof production>>()
  const queue = new Set<Crate>()
  for (const [path, value] of manifests) {
    const manifest = fields(value)
    const meta = fields(manifest.get('package') ?? {})
    const name = string(meta.get('name') ?? '')
    const version = meta.get('version')
    const release = typeof version === 'object' ? sharedVersion : version
    const pkg = index.get(
      typeof release === 'string' && release.length <= 256 ? `${name} ${release}` : name,
    )
    if (pkg?.source !== null) {
      continue
    }
    filters.set(pkg, filters.has(pkg) ? null : production(manifest, inherited))
    // Local path dependencies are workspace members unless explicitly excluded.
    if (path === 'Cargo.toml' || (root.has('workspace') && !excluded.has(path))) {
      queue.add(pkg)
    }
  }
  // Keep missing members in scope, even when only some manifests are available.
  if (root.has('workspace')) {
    for (const pkg of packages) {
      if (pkg.source === null && !filters.has(pkg)) {
        queue.add(pkg)
      }
    }
  }
  let broad = queue.size === 0
  if (broad) {
    for (const pkg of packages) {
      queue.add(pkg)
    }
  }
  const result: PackageSet = { packages: [], skipped: 0, coverage: '' }
  for (const pkg of queue) {
    if (pkg.source === CRATES) {
      result.packages.push({ name: pkg.name, version: pkg.version })
    } else if (pkg.source !== null) {
      result.skipped += 1
    }
    const include = filters.get(pkg)
    if (pkg.source === null && !include) {
      broad = true
    }
    for (const edge of pkg.dependencies) {
      const dependency = index.get(edge)
      if (!dependency) {
        throw new Error('Missing or ambiguous dependency in Cargo.lock. Regenerate the lockfile.')
      }
      if (!include || include(dependency)) {
        queue.add(dependency)
      }
    }
  }
  result.coverage = broad
    ? 'Partial crates.io inventory. Missing or ambiguous Cargo.toml files can leave dev dependencies in scope.'
    : 'Partial crates.io inventory across targets and features. Scan a local Rust binary to see its embedded packages.'
  return result
}
