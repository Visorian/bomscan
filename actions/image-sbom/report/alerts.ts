import { family, packageKey } from '../../../server/package-identity.ts'
/*
 * Dependabot alerts as the comparison reads them, and whether one covers a group of image
 * findings. An alert matches only when it names one of the group's advisories for the same
 * package, links to the manifest that accounts for the group's source location, and its range
 * holds every installed version. A shared CVE alone never matches.
 */
import { array, fields, nullable, number, oneOf, optional, string } from '../../../shared/json.ts'
import { parseRange } from '../../../shared/version-range.ts'

type AlertState = 'open' | 'dismissed' | 'auto_dismissed' | 'fixed'

interface DependabotAlert {
  readonly number: number
  readonly state: AlertState
  /** OSV's ecosystem family for the alert's package, or null for one OSV doesn't name. */
  readonly ecosystem: string | null
  readonly name: string
  /** The manifest Dependabot found the dependency in; null when the alert doesn't say. */
  readonly manifest: string | null
  readonly scope: 'runtime' | 'development' | null
  /** The advisory's GHSA and CVE identifiers, upper case. */
  readonly identifiers: readonly string[]
  readonly range: string
}

/** Dependabot's ecosystem names by OSV's. */
const DEPENDABOT_ECOSYSTEMS: Readonly<Record<string, string>> = {
  'crates.io': 'rust',
  'GitHub Actions': 'actions',
  Go: 'go',
  Hex: 'erlang',
  Maven: 'maven',
  npm: 'npm',
  NuGet: 'nuget',
  Packagist: 'composer',
  Pub: 'pub',
  PyPI: 'pip',
  RubyGems: 'rubygems',
  SwiftURL: 'swift',
}
const OSV_ECOSYSTEMS = new Map(
  Object.entries(DEPENDABOT_ECOSYSTEMS).map(([osv, dependabot]) => [dependabot, osv]),
)
// Ecosystems whose versions follow SemVer, so ranges order them in full.
const SEMVER = new Set(['npm', 'Go', 'crates.io'])
const NUMERIC = /^\d+(?:\.\d+)*$/u
const BOUND = /^(?:<=|>=|<|>|=)\s*(?<version>\S+)$/u

/** Whether Dependabot can alert on packages of an OSV ecosystem at all. */
function dependabotCovers(ecosystem: string): boolean {
  return DEPENDABOT_ECOSYSTEMS[family(ecosystem)] !== undefined
}

/** One alert of the REST API's list; throws when a field the comparison needs has another shape. */
function parseAlert(value: unknown): DependabotAlert {
  const data = fields(value)
  const dependency = fields(data.get('dependency'))
  const named = fields(dependency.get('package'))
  const advisory = fields(data.get('security_advisory'))
  const vulnerability = fields(data.get('security_vulnerability'))
  const identifiers = [
    string(advisory.get('ghsa_id')),
    ...[nullable(advisory.get('cve_id'), string)].filter((id): id is string => id !== null),
    ...array(advisory.get('identifiers') ?? []).map((entry) => string(fields(entry).get('value'))),
  ].map((id) => id.toUpperCase())
  const manifest = optional(dependency.get('manifest_path'), string)
  return {
    ecosystem: OSV_ECOSYSTEMS.get(string(named.get('ecosystem')).toLowerCase()) ?? null,
    identifiers: [...new Set(identifiers)].toSorted(),
    manifest: manifest === '' ? null : manifest,
    name: string(named.get('name')),
    number: number(data.get('number')),
    range: string(vulnerability.get('vulnerable_version_range')),
    scope: optional(dependency.get('scope'), (scope) =>
      oneOf(scope, ['runtime', 'development'] as const),
    ),
    state: oneOf(data.get('state'), ['open', 'dismissed', 'auto_dismissed', 'fixed'] as const),
  }
}

/**
 * Whether Dependabot's range holds a version: true or false when the ecosystem's versions can be
 * ordered, null when they can't. SemVer ecosystems order every version; the others only versions
 * of plain dotted numbers, which every one of them orders the same way.
 */
function rangeHolds(ecosystem: string, range: string, version: string): boolean | null {
  if (!SEMVER.has(family(ecosystem))) {
    const bounds = range.split(',').map((part) => BOUND.exec(part.trim())?.groups?.['version'])
    if (
      !NUMERIC.test(version) ||
      bounds.some((bound) => bound === undefined || !NUMERIC.test(bound))
    ) {
      return null
    }
  }
  try {
    return parseRange(range)(version)
  } catch {
    return null
  }
}

/** What an alert says about a group of findings. */
type AlertMatch =
  | { readonly kind: 'unrelated' }
  /** The same advisory and package in a manifest the group's evidence does not name. */
  | { readonly kind: 'elsewhere' }
  | { readonly kind: 'match' }
  | { readonly kind: 'ambiguous'; readonly why: string }

interface MatchTarget {
  readonly ecosystem: string
  readonly name: string
  readonly identifiers: ReadonlySet<string>
  readonly versions: readonly string[]
  /** The manifests that account for the group's location, the location's file included. */
  readonly manifests: readonly string[]
}

function matchAlert(alert: DependabotAlert, target: MatchTarget): AlertMatch {
  if (
    alert.ecosystem === null ||
    !alert.identifiers.some((id) => target.identifiers.has(id)) ||
    packageKey({ ecosystem: alert.ecosystem, name: alert.name }) !==
      packageKey({ ecosystem: target.ecosystem, name: target.name })
  ) {
    return { kind: 'unrelated' }
  }
  if (alert.manifest === null) {
    return { kind: 'ambiguous', why: `alert #${String(alert.number)} names no manifest` }
  }
  if (!target.manifests.includes(alert.manifest)) {
    return { kind: 'elsewhere' }
  }
  const holds = target.versions.map((version) => rangeHolds(target.ecosystem, alert.range, version))
  if (holds.every((held) => held === false)) {
    return { kind: 'unrelated' }
  }
  if (holds.some((held) => held !== true)) {
    return {
      kind: 'ambiguous',
      why: `alert #${String(alert.number)} has a range bomscan can't compare with every installed version`,
    }
  }
  if (
    (alert.state === 'dismissed' || alert.state === 'auto_dismissed') &&
    alert.scope !== 'runtime'
  ) {
    // A dismissal may rest on a development scope that the shipped image contradicts.
    return {
      kind: 'ambiguous',
      why: `alert #${String(alert.number)} was dismissed with ${alert.scope ?? 'an unknown'} scope, but an image ships the package`,
    }
  }
  return { kind: 'match' }
}

export { dependabotCovers, matchAlert, parseAlert, rangeHolds }
export type { AlertMatch, AlertState, DependabotAlert, MatchTarget }
