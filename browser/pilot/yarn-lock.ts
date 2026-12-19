import type { PackagePin } from './javascript-npm.ts'

export interface YarnLockEntry {
  readonly name: string
  readonly version: string
  readonly integrity: string
  readonly resolved: string
  readonly specifiers: readonly string[]
  readonly dependencies: ReadonlyMap<string, string>
  readonly optionalDependencies: ReadonlyMap<string, string>
}

const PACKAGE = /^(?:@[a-z\d][a-z\d._-]*\/)?[a-z\d][a-z\d._-]*$/iu
const LINE_BREAK = /\r?\n/u
const V1_HEADER = /#\s*yarn lockfile v1\b/u
const FIELD = /^(?<key>version|resolved|integrity)\s+(?<value>.+)$/u
const DEP = /^(?<name>"[^"]+"|[^\s"]+)\s+(?<range>"[^"]+"|\S+)$/u
const REGISTRY_HOSTS = new Set(['registry.npmjs.org', 'registry.yarnpkg.com'])

function unquote(value: string): string {
  const trimmed = value.trim()
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function splitHeaderKeys(line: string): string[] {
  const header = line.endsWith(':') ? line.slice(0, -1) : line
  const keys: string[] = []
  let current = ''
  let inQuote = false
  for (const ch of header) {
    if (ch === '"') {
      inQuote = !inQuote
      current += ch
    } else if (ch === ',' && !inQuote) {
      const key = unquote(current)
      if (key) {
        keys.push(key)
      }
      current = ''
    } else {
      current += ch
    }
  }
  const last = unquote(current)
  if (last) {
    keys.push(last)
  }
  return keys
}

function packageNameFromSpecifier(specifier: string): string | undefined {
  const alias = specifier.indexOf('@npm:')
  const target = alias > 0 ? specifier.slice(alias + 5) : specifier
  const at = target.lastIndexOf('@')
  if (at <= 0) {
    return undefined
  }
  const name = target.slice(0, at)
  return PACKAGE.test(name) ? name : undefined
}

function isPublicRegistryTarball(resolved: string, expectedUrl: string): boolean {
  const parsed = URL.parse(resolved)
  const expected = URL.parse(expectedUrl)
  return (
    parsed !== null &&
    expected !== null &&
    parsed.protocol === 'https:' &&
    REGISTRY_HOSTS.has(parsed.hostname) &&
    parsed.pathname === expected.pathname
  )
}

/**
 * Parse a Yarn v1 lockfile (`# yarn lockfile v1`). Returns validated package
 * entries keyed by each declared `name@range` specifier. Never trusts lockfile
 * `resolved` URLs; callers derive public npm registry URLs via `registryPin`.
 */
export function parseYarnLock(text: string): {
  entries: YarnLockEntry[]
  bySpecifier: Map<string, YarnLockEntry>
} {
  if (!V1_HEADER.test(text)) {
    throw new Error('Expected a Yarn v1 lockfile.')
  }
  const entries: YarnLockEntry[] = []
  const bySpecifier = new Map<string, YarnLockEntry>()
  let current: {
    name: string
    version: string
    integrity: string
    resolved: string
    specifiers: string[]
    dependencies: Map<string, string>
    optionalDependencies: Map<string, string>
  } | null = null
  let section: 'dependencies' | 'optionalDependencies' | null = null

  function flush(): void {
    if (!current) {
      return
    }
    const entry: YarnLockEntry = current
    entries.push(entry)
    for (const spec of current.specifiers) {
      bySpecifier.set(spec, entry)
    }
    current = null
    section = null
  }

  for (const rawLine of text.split(LINE_BREAK)) {
    const trimmed = rawLine.trim()
    if (trimmed === '' || trimmed.startsWith('#')) {
      continue
    }
    if (!rawLine.startsWith(' ')) {
      flush()
      const specifiers = splitHeaderKeys(trimmed)
      const names = new Set(specifiers.map((spec) => packageNameFromSpecifier(spec)))
      const [name] = names
      if (specifiers.length === 0 || names.size !== 1 || name === undefined) {
        current = null
        continue
      }
      current = {
        name,
        version: '',
        integrity: '',
        resolved: '',
        specifiers,
        dependencies: new Map(),
        optionalDependencies: new Map(),
      }
      continue
    }
    if (!current) {
      continue
    }
    if (rawLine.startsWith('  ') && !rawLine.startsWith('    ')) {
      if (trimmed === 'dependencies:') {
        section = 'dependencies'
      } else if (trimmed === 'optionalDependencies:') {
        section = 'optionalDependencies'
      } else {
        section = null
        const match = FIELD.exec(trimmed)?.groups
        const value = unquote(match?.['value'] ?? '')
        if (match?.['key'] === 'version') {
          current.version = value
        } else if (match?.['key'] === 'integrity') {
          current.integrity = value
        } else if (match?.['key'] === 'resolved') {
          current.resolved = value
        }
      }
      continue
    }
    if (rawLine.startsWith('    ') && section !== null) {
      const match = DEP.exec(trimmed)?.groups
      const depName = unquote(match?.['name'] ?? '')
      const depRange = unquote(match?.['range'] ?? '')
      if (depName && depRange) {
        current[section].set(depName, depRange)
      }
    }
  }
  flush()
  return { entries, bySpecifier }
}

/**
 * Rewrite a Yarn v1 lockfile so every verified registry package fetches from
 * the isolated guest registry instead of arbitrary lockfile URLs, returning a
 * map from guest URL pathname to verified npm `PackagePin`.
 */
export function rewriteYarnLockForGuest(
  text: string,
  guestOrigin: string,
  pinFor: (name: string, version: string, integrity: string) => PackagePin,
  stripIntegrity = false,
): {
  lockfile: string
  pins: Map<string, PackagePin>
  names: Map<string, string>
  byPackage: Map<string, PackagePin>
} {
  const { entries, bySpecifier } = parseYarnLock(text)
  const pins = new Map<string, PackagePin>()
  const names = new Map<string, string>()
  const byPackage = new Map<string, PackagePin>()
  const guestUrls = new Map<YarnLockEntry, string>()
  for (const entry of entries) {
    if (!entry.version || !entry.integrity) {
      throw new Error(`Missing version or integrity in yarn.lock for ${entry.name}.`)
    }
    const pin = pinFor(entry.name, entry.version, entry.integrity)
    if (entry.resolved && !isPublicRegistryTarball(entry.resolved, pin.url)) {
      throw new Error(`Expected an npm registry tarball for ${entry.name}@${entry.version}.`)
    }
    const pathname = new URL(pin.url).pathname
    const existing = pins.get(pathname)
    if (existing && (existing.version !== pin.version || existing.sha512 !== pin.sha512)) {
      throw new Error(`Conflicting yarn.lock integrity for ${entry.name}@${entry.version}.`)
    }
    const pkgKey = `${entry.name}\0${pin.version}`
    const existingPkg = byPackage.get(pkgKey)
    if (existingPkg && existingPkg.sha512 !== pin.sha512) {
      throw new Error(`Conflicting yarn.lock integrity for ${entry.name}@${entry.version}.`)
    }
    pins.set(pathname, pin)
    names.set(pathname, entry.name)
    byPackage.set(pkgKey, pin)
    guestUrls.set(entry, `${guestOrigin}${pathname}`)
  }
  const output: string[] = []
  let activeEntry: YarnLockEntry | undefined
  for (const rawLine of text.split(LINE_BREAK)) {
    const trimmed = rawLine.trim()
    if (trimmed !== '' && !trimmed.startsWith('#') && !rawLine.startsWith(' ')) {
      const specs = splitHeaderKeys(trimmed)
      activeEntry = specs[0] === undefined ? undefined : bySpecifier.get(specs[0])
      if (!activeEntry) {
        throw new Error(`Unsupported yarn.lock entry: ${trimmed}.`)
      }
      output.push(rawLine)
      continue
    }
    if (rawLine.startsWith('  ') && !rawLine.startsWith('    ')) {
      const match = FIELD.exec(trimmed)?.groups
      if (match?.['key'] === 'resolved') {
        const mapped = activeEntry ? guestUrls.get(activeEntry) : undefined
        if (mapped === undefined) {
          throw new Error('Could not map yarn.lock resolved entry to guest registry.')
        }
        output.push(`  resolved "${mapped}"`)
        continue
      }
      if (stripIntegrity && match?.['key'] === 'integrity') {
        continue
      }
    }
    output.push(rawLine)
  }
  return { lockfile: output.join('\n'), pins, names, byPackage }
}
