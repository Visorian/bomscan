/*
 * One package identity for lockfile packages and image components, so the two can be compared and
 * searched together. Lockfile packages carry the ecosystem, name and version osv-scanner reports;
 * an image component carries a purl, which is mapped to the same ecosystem names. Go versions lose
 * their `v` prefix, as osv-scanner reports them, and PyPI names are compared in their normalized
 * form. Names compare without case, which only joins names no registry would tell apart.
 */

interface PackageIdentity {
  readonly ecosystem: string
  readonly name: string
  readonly version: string
}

/** Purl types that name operating system packages, by the ecosystem bomscan shows for them. */
const OS_ECOSYSTEMS: Readonly<Record<string, string>> = {
  alpm: 'Arch Linux',
  apk: 'Alpine',
  deb: 'Debian',
  rpm: 'RPM',
}

/** Purl types by the ecosystem name osv-scanner gives the same packages in a lockfile. */
const ECOSYSTEMS: Readonly<Record<string, string>> = {
  cargo: 'crates.io',
  cocoapods: 'CocoaPods',
  composer: 'Packagist',
  conan: 'ConanCenter',
  cran: 'CRAN',
  gem: 'RubyGems',
  golang: 'Go',
  hackage: 'Hackage',
  hex: 'Hex',
  maven: 'Maven',
  npm: 'npm',
  nuget: 'NuGet',
  pub: 'Pub',
  pypi: 'PyPI',
  swift: 'SwiftURL',
}

const PURL = /^pkg:(?<type>[a-z][a-z\d.+-]*)\/(?<path>[^?#]+)/iu
const PYPI_SEPARATORS = /[-_.]+/gu
const LEADING_GO_VERSION = /^(?:v|go(?=\d))/u

function decode(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch {
    return text
  }
}

/** The ecosystem family of a name osv-scanner reports, such as `Alpine` for `Alpine:v3.24`. */
function family(ecosystem: string): string {
  const colon = ecosystem.indexOf(':')
  return colon === -1 ? ecosystem : ecosystem.slice(0, colon)
}

function isOsEcosystem(ecosystem: string): boolean {
  const name = family(ecosystem)
  return (
    Object.values(OS_ECOSYSTEMS).includes(name) ||
    ['Ubuntu', 'Red Hat', 'Rocky Linux', 'AlmaLinux', 'Wolfi', 'Chainguard', 'openSUSE'].includes(
      name,
    )
  )
}

/** A version as compared: Go's `v1.2.3` and stdlib's `go1.2.3` are osv-scanner's `1.2.3`. */
function normalizedVersion(ecosystem: string, version: string): string {
  return family(ecosystem) === 'Go' ? version.replace(LEADING_GO_VERSION, '') : version
}

function normalizedName(ecosystem: string, name: string): string {
  const lower = name.toLowerCase()
  return family(ecosystem) === 'PyPI' ? lower.replaceAll(PYPI_SEPARATORS, '-') : lower
}

/** The key two identities share when they name the same package, whatever its version. */
function packageKey(identity: Pick<PackageIdentity, 'ecosystem' | 'name'>): string {
  return `${family(identity.ecosystem)}\u0000${normalizedName(identity.ecosystem, identity.name)}`
}

/** The name and version a purl gives, in the ecosystem osv-scanner would report it under. */
function identityOfPurl(purl: string): PackageIdentity | null {
  const parts = PURL.exec(purl)?.groups
  const type = parts?.['type']?.toLowerCase() ?? ''
  const path = parts?.['path'] ?? ''
  const at = path.lastIndexOf('@')
  if (at <= path.lastIndexOf('/') || at === path.length - 1) {
    return null
  }
  const segments = path
    .slice(0, at)
    .split('/')
    .map((segment) => decode(segment))
  const name = segments.at(-1) ?? ''
  const namespace = segments.slice(0, -1).join('/')
  const version = decode(path.slice(at + 1))
  const os = OS_ECOSYSTEMS[type]
  if (os !== undefined) {
    const distro = namespace.toLowerCase()
    const ecosystem = type === 'deb' && distro === 'ubuntu' ? 'Ubuntu' : os
    return { ecosystem, name, version }
  }
  const ecosystem = ECOSYSTEMS[type] ?? type
  let fullName = namespace === '' ? name : `${namespace}/${name}`
  if (type === 'maven') {
    fullName = namespace === '' ? name : `${namespace}:${name}`
  }
  return { ecosystem, name: fullName, version: normalizedVersion(ecosystem, version) }
}

export {
  family,
  identityOfPurl,
  isOsEcosystem,
  normalizedName,
  normalizedVersion,
  OS_ECOSYSTEMS,
  packageKey,
}
export type { PackageIdentity }
