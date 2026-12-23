/*
 * Group OSV-Scanner results by advisory group and package version. Use the group's max_severity
 * or the reviewed rating when that field is missing. Skip Debian's "unimportant" advisories.
 * Keep each package's purl, locations and fixed versions.
 */
import { array, fields, string } from './json.ts'

type Fields = ReadonlyMap<string, unknown>
/** Whether a lockfile needs a package to run or only for development. */
type Scope = 'runtime' | 'dev'
type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'

/** Where a package was found: a lockfile by repository path, or an image by service. */
interface FindingLocation {
  readonly kind: 'lockfile' | 'image'
  readonly path: string
  /** For a lockfile, whether the package is runtime or dev there; null when unknown or an image. */
  readonly scope: Scope | null
  /** This installed version also satisfies a peer dependency in this lockfile. */
  readonly peer?: boolean
}

/** One event of an OSV range, named as OSV names it. */
interface RangeEvent {
  readonly kind: 'introduced' | 'fixed' | 'last_affected' | 'limit'
  readonly version: string
}

/** A SEMVER or ECOSYSTEM range of OSV: its events in the record's order. */
type AffectedRange = readonly RangeEvent[]

/** A package as osv-scanner identifies it. */
interface PackageIdentity {
  readonly ecosystem: string
  readonly name: string
  readonly version: string
}

/** One advisory group that affects one package version. */
interface Finding {
  /** The group's first OSV identifier, such as a GHSA or DEBIAN-CVE record. */
  readonly advisory: string
  /** Every identifier OSV-Scanner grouped, the first one included. */
  readonly ids: readonly string[]
  /** The CVE identifiers the group names. */
  readonly cves: readonly string[]
  /**
   * Every identifier, alias and upstream identifier the group and its advisories name, sorted, for
   * comparison with other advisory databases. Absent on findings read back from storage.
   */
  readonly aliases?: readonly string[]
  /** OSV's ecosystem of the package, such as "Debian:13", "Go" or "npm"; empty when unknown. */
  readonly ecosystem: string
  readonly name: string
  readonly version: string
  readonly purl: string | null
  readonly severity: Severity
  readonly summary: string
  /** Versions that fix it; none when no fix is released yet. */
  readonly fixed: readonly string[]
  /**
   * The version that fixes the affected range the installed version is in, when OSV's ranges name
   * it without ordering versions: every range of the package ends at that one fix. Null otherwise.
   */
  readonly soleFix: string | null
  /**
   * The package's SEMVER and ECOSYSTEM ranges across the group's advisories: a version is affected
   * when any of them holds it. Null when they can't tell, and for findings stored before bomscan
   * kept them, until the next match.
   */
  readonly ranges: readonly AffectedRange[] | null
  readonly url: string
  readonly locations: readonly FindingLocation[]
}

const NODE_CORE_PREFIX = 'NODEJS-CORE-'
const CVE_PREFIX = 'CVE-'
const NODE_ECOSYSTEM = 'Node.js'

/** Where an advisory link points: security-wg for unnumbered Node.js records, cve.org for Node.js CVEs, else osv.dev. */
function advisoryUrl(advisory: string, ecosystem?: string): string {
  if (advisory.startsWith(NODE_CORE_PREFIX)) {
    const key = advisory.slice(NODE_CORE_PREFIX.length)
    return `https://github.com/nodejs/security-wg/blob/main/vuln/core/${encodeURIComponent(key)}.json`
  }
  if (ecosystem === NODE_ECOSYSTEM && advisory.startsWith(CVE_PREFIX)) {
    return `https://www.cve.org/CVERecord?id=${encodeURIComponent(advisory)}`
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(advisory)}`
}

const levels = { critical: 9, high: 7, medium: 4 }
const ratings: Readonly<Record<string, Severity>> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  LOW: 'low',
  MEDIUM: 'medium',
  MODERATE: 'medium',
}

function list(value: unknown): readonly unknown[] {
  return Array.isArray(value) ? value : []
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function firstLine(value: string): string {
  const end = value.indexOf('\n')
  return end === -1 ? value : value.slice(0, end)
}

function scoreSeverity(score: number): Severity {
  if (score >= levels.critical) {
    return 'critical'
  }
  if (score >= levels.high) {
    return 'high'
  }
  return score >= levels.medium ? 'medium' : 'low'
}

/** OSV-Scanner's group score when it has one, else a reviewed rating the advisories carry. */
function severityOf(group: Fields, records: readonly Fields[]): Severity {
  const maximum = group.get('max_severity')
  const score = typeof maximum === 'string' && maximum !== '' ? Number(maximum) : Number.NaN
  if (Number.isFinite(score)) {
    return scoreSeverity(score)
  }
  const rated = records
    .map((record) => fields(record.get('database_specific') ?? {}).get('severity'))
    .find((rating) => typeof rating === 'string' && ratings[rating] !== undefined)
  return typeof rated === 'string' ? (ratings[rated] ?? 'unknown') : 'unknown'
}

/** Each advisory's entries for that exact package, by name and ecosystem. */
function packageEntries(records: readonly Fields[], identity: Fields): Fields[][] {
  return records.map((record) =>
    list(record.get('affected'))
      .map((affected) => fields(affected))
      .filter((affected) => {
        const named = fields(affected.get('package') ?? {})
        return (
          named.get('name') === identity.get('name') &&
          named.get('ecosystem') === identity.get('ecosystem')
        )
      }),
  )
}

/** The versions that fix a package, from the advisories' entries for that exact package. */
function fixedVersions(records: readonly Fields[], identity: Fields): string[] {
  const versions = packageEntries(records, identity)
    .flat()
    .flatMap((affected) => list(affected.get('ranges')))
    .flatMap((range) => list(fields(range).get('events')))
    .map((event) => fields(event).get('fixed'))
    .filter((fixed): fixed is string => typeof fixed === 'string')
  return [...new Set(versions)]
}

/** A range's fixed version when it is one introduced version up to one fix, else null. */
function closedRangeFix(value: unknown): string | null {
  const range = fields(value)
  const events = list(range.get('events')).map((event) => fields(event))
  const [first, second] = events
  if (
    (range.get('type') !== 'ECOSYSTEM' && range.get('type') !== 'SEMVER') ||
    events.length !== 2 ||
    first === undefined ||
    second === undefined
  ) {
    return null
  }
  const [introduced, fixed] = first.has('introduced') ? [first, second] : [second, first]
  const version = fixed.get('fixed')
  return introduced.size === 1 &&
    introduced.has('introduced') &&
    fixed.size === 1 &&
    typeof version === 'string' &&
    version !== ''
    ? version
    : null
}

/**
 * The fix of the range the installed version is in, without ordering versions. OSV-Scanner reports
 * only advisories that affect the installed version, so when every range of the package in each of
 * them runs from one introduced version to the same fix F, the installed version comes before F
 * and F fixes it. A range that stays open, ends at a last affected version or a limit, or another
 * fix leaves it to ordering, as does an advisory without a range for the package.
 */
function soleFix(
  records: readonly Fields[],
  identity: Fields,
  ids: readonly string[],
): string | null {
  if (records.length === 0 || records.length !== ids.length) {
    return null
  }
  const perRecord = packageEntries(records, identity).map((entries) =>
    entries.flatMap((affected) => {
      const ranges = list(affected.get('ranges'))
      return ranges.length === 0 ? [null] : ranges.map((range) => closedRangeFix(range))
    }),
  )
  const fixes = perRecord.flat()
  const [fix = null] = fixes
  return perRecord.every((ranges) => ranges.length > 0) &&
    fixes.every((candidate) => candidate !== null && candidate === fix)
    ? fix
    : null
}

const RANGE_EVENTS = ['introduced', 'fixed', 'last_affected', 'limit'] as const

/** A range's events, each exactly one of OSV's four with a version, or null. */
function rangeEvents(value: unknown): RangeEvent[] | null {
  const events = list(fields(value).get('events')).map((event): RangeEvent | null => {
    const entry = fields(event)
    const kinds = RANGE_EVENTS.filter((kind) => entry.has(kind))
    const [kind] = kinds
    const version = kind === undefined ? undefined : entry.get(kind)
    return kind !== undefined && kinds.length === 1 && typeof version === 'string' && version !== ''
      ? { kind, version }
      : null
  })
  return events.length > 0 && events.every((event) => event !== null) ? events : null
}

/**
 * The package's SEMVER and ECOSYSTEM ranges across the group's advisories. GIT ranges name commits
 * and are left out. Null when they can't tell whether a version is affected: an advisory of the
 * group is missing or has no such range for the package, or an event isn't one OSV defines.
 */
function affectedRanges(
  records: readonly Fields[],
  identity: Fields,
  ids: readonly string[],
): AffectedRange[] | null {
  if (records.length === 0 || records.length !== ids.length) {
    return null
  }
  const perRecord = packageEntries(records, identity).map((entries) =>
    entries
      .flatMap((affected) => list(affected.get('ranges')))
      .filter((range) => {
        const type = fields(range).get('type')
        return type === 'SEMVER' || type === 'ECOSYSTEM'
      })
      .map((range) => rangeEvents(range)),
  )
  const ranges = perRecord.flat()
  return perRecord.every((entries) => entries.length > 0) && ranges.every((range) => range !== null)
    ? ranges
    : null
}

/** Ranges as `affectedRanges` gives them, read back from storage or the feed; throws otherwise. */
function parseRanges(value: unknown): AffectedRange[] {
  return array(value).map((range) =>
    array(range).map((event): RangeEvent => {
      const entry = fields(event)
      const kind = RANGE_EVENTS.find((name) => name === entry.get('kind'))
      if (kind === undefined) {
        throw new TypeError('Invalid range event.')
      }
      return { kind, version: string(entry.get('version')) }
    }),
  )
}

/** Debian's security team marks some advisories as having no security impact in Debian. */
function unimportant(group: Fields): boolean {
  const analysis = group.get('experimental_analysis')
  const entries: unknown[] =
    typeof analysis === 'object' && analysis !== null ? Object.values(analysis) : []
  return entries.length > 0 && entries.every((entry) => fields(entry).get('unimportant') === true)
}

interface Found {
  readonly identity: Fields
  /** The package's advisories, by id. */
  readonly records: ReadonlyMap<string, Fields>
  readonly location: FindingLocation
}

function groupFinding(found: Found, group: Fields, earlier: Finding | undefined): Finding {
  const { identity, records, location } = found
  const ids = array(group.get('ids')).map((id) => string(id))
  const grouped = ids.flatMap((id) => {
    const record = records.get(id)
    return record === undefined ? [] : [record]
  })
  const names = [
    ...ids,
    ...list(group.get('aliases')),
    ...grouped.flatMap((record) => list(record.get('upstream'))),
  ]
  const advisory = ids[0] ?? ''
  // Debian's advisories have details but no summary; their first line serves as one.
  const summary = grouped
    .flatMap((record) => [record.get('summary'), firstLine(text(record.get('details')))])
    .find((entry) => typeof entry === 'string' && entry !== '')
  const purl = identity.get('purl')
  const locations = [...(earlier?.locations ?? []), location]
  return {
    advisory,
    aliases: [
      ...new Set([
        ...(earlier?.aliases ?? []),
        ...names.filter((name): name is string => typeof name === 'string' && name !== ''),
        ...grouped.flatMap((record) =>
          list(record.get('aliases')).filter(
            (name): name is string => typeof name === 'string' && name !== '',
          ),
        ),
      ]),
    ].toSorted(),
    cves: [
      ...new Set(
        names.filter((name): name is string => typeof name === 'string' && name.startsWith('CVE-')),
      ),
    ],
    ecosystem: text(identity.get('ecosystem')),
    fixed: fixedVersions(grouped, identity),
    ids,
    locations: locations.filter(
      (entry, index) =>
        locations.findIndex((other) => other.kind === entry.kind && other.path === entry.path) ===
        index,
    ),
    name: string(identity.get('name')),
    purl: typeof purl === 'string' && purl !== '' ? purl : (earlier?.purl ?? null),
    ranges: affectedRanges(grouped, identity, ids),
    severity: severityOf(group, grouped),
    soleFix: soleFix(grouped, identity, ids),
    summary: typeof summary === 'string' ? summary : '',
    url: advisoryUrl(advisory),
    version: text(identity.get('version')),
  }
}

/** The key a finding is stored by: its advisory group and package version. */
function findingKey(finding: Pick<Finding, 'advisory' | 'ecosystem' | 'name' | 'version'>): string {
  return `${finding.advisory} ${finding.ecosystem} ${finding.name} ${finding.version}`
}

/** Names where a result's source path found a package, or null to leave it out. */
type Locate = (path: string, identity: PackageIdentity) => FindingLocation | null

/**
 * One finding per advisory group and package version, gathering every location that has it,
 * across one or more OSV-Scanner outputs, each with its own `locate`.
 */
function findingsOfAll(
  outputs: readonly { readonly osv: unknown; readonly locate: Locate }[],
): Finding[] {
  const found = new Map<string, Finding>()
  const results = outputs.flatMap(({ osv, locate }) =>
    osv === null ? [] : list(fields(osv).get('results')).map((value) => ({ locate, value })),
  )
  for (const { locate, value } of results) {
    const result = fields(value)
    const path = string(fields(result.get('source')).get('path'))
    for (const entry of list(result.get('packages'))) {
      const item = fields(entry)
      const identity = fields(item.get('package'))
      const location = locate(path, {
        ecosystem: text(identity.get('ecosystem')),
        name: string(identity.get('name')),
        version: text(identity.get('version')),
      })
      if (location === null) {
        continue
      }
      const records = new Map(
        list(item.get('vulnerabilities')).map((raw): [string, Fields] => {
          const record = fields(raw)
          return [string(record.get('id')), record]
        }),
      )
      for (const group of list(item.get('groups')).map((raw) => fields(raw))) {
        if (unimportant(group)) {
          continue
        }
        const key = findingKey({
          advisory: string(array(group.get('ids'))[0] ?? ''),
          ecosystem: text(identity.get('ecosystem')),
          name: string(identity.get('name')),
          version: text(identity.get('version')),
        })
        found.set(key, groupFinding({ identity, location, records }, group, found.get(key)))
      }
    }
  }
  return [...found.values()]
}

/** The findings of one OSV-Scanner output. */
function findingsOf(osv: unknown, locate: Locate): Finding[] {
  return findingsOfAll([{ locate, osv }])
}

export { advisoryUrl, findingKey, findingsOf, parseRanges }
export type {
  AffectedRange,
  Finding,
  FindingLocation,
  PackageIdentity,
  RangeEvent,
  Scope,
  Severity,
}
