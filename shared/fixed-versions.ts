/*
 * Which version OSV lists as fixing a finding, and the version order that decides it. The server's
 * remediation steps and the Findings page both answer it, so it lives here.
 */
import type { FeedFinding } from './findings-model.ts'
import type { AffectedRange } from './osv-findings.ts'
import { compareVersions as compareSemver } from './version-range.ts'

const numbers = new Intl.Collator('en', { numeric: true })
const LEADING_V = /^v/u
// Ecosystems whose versions follow SemVer, so version-range.ts orders them.
const SEMVER_ECOSYSTEMS: ReadonlySet<string> = new Set(['npm', 'Go', 'crates.io', 'Node.js'])

/** The first version OSV lists as fixed after the affected one, or why there is none or it's unknown. */
type FixedIn =
  | { readonly state: 'available'; readonly version: string }
  | { readonly state: 'none'; readonly reason: string }
  | { readonly state: 'unknown'; readonly reason: string }

/**
 * Orders versions for display: SemVer's order in an ecosystem that follows it, else by their
 * numeric parts, ignoring Go's leading v. Only the SemVer order decides which version fixes another.
 */
function compareVersions(left: string, right: string, ecosystem = ''): number {
  const semver = SEMVER_ECOSYSTEMS.has(ecosystem) ? compareSemver(left, right) : null
  return semver ?? numbers.compare(left.replace(LEADING_V, ''), right.replace(LEADING_V, ''))
}

type FixFields = Pick<FeedFinding, 'ecosystem' | 'fixed' | 'soleFix' | 'version'>

/**
 * The first version OSV lists as fixed after the affected one; older ones fix another range. SemVer
 * decides that where it applies. Otherwise the sole fix of the affected range answers it, since
 * OSV's ranges name that one without ordering versions, and without one which comes after is
 * unknown, which never means that no fix is published.
 */
function fixedIn(finding: FixFields): FixedIn {
  const { ecosystem, fixed, soleFix, version } = finding
  if (fixed.length === 0) {
    return { reason: 'OSV lists no fixed version.', state: 'none' }
  }
  const sole: FixedIn | null = soleFix === null ? null : { state: 'available', version: soleFix }
  const listed = fixed.toSorted((left, right) => compareVersions(left, right, ecosystem))
  const which = listed.length === 1 ? 'whether it' : 'which of them'
  if (!SEMVER_ECOSYSTEMS.has(ecosystem)) {
    return (
      sole ?? {
        reason: `OSV lists ${listed.join(', ')} as fixed, but bomscan can't order ${ecosystem || 'these'} versions, so ${which} comes after ${version} is unknown.`,
        state: 'unknown',
      }
    )
  }
  if (compareSemver(version, version) === null) {
    return (
      sole ?? {
        reason: `${version} isn't a SemVer version, so whether ${listed.join(' or ')} comes after it is unknown.`,
        state: 'unknown',
      }
    )
  }
  const later = listed.find((candidate) => (compareSemver(candidate, version) ?? 0) > 0)
  if (later !== undefined) {
    return { state: 'available', version: later }
  }
  const unordered = listed.filter((candidate) => compareSemver(candidate, version) === null)
  if (unordered.length > 0) {
    return (
      sole ?? {
        reason: `OSV lists ${unordered.join(', ')} as fixed, which aren't SemVer versions, so whether one comes after ${version} is unknown.`,
        state: 'unknown',
      }
    )
  }
  return {
    reason: `OSV lists no fixed version after ${version}; ${listed.join(', ')} fix another affected range.`,
    state: 'none',
  }
}

/** SemVer's order of two versions that both parse as SemVer. */
function semverOrder(left: string, right: string): number {
  return compareSemver(left, right) ?? 0
}

/**
 * Whether one OSV range holds a version, evaluated as OSV's schema does: its events in version
 * order, an introduced one starting an affected span, a fixed one ending it, a last affected one
 * ending it after that version, and a limit capping the range. Null when a version isn't SemVer.
 */
function rangeHolds(range: AffectedRange, version: string): boolean | null {
  const bounded = range.filter((event) => !(event.kind === 'limit' && event.version === '*'))
  if (bounded.some((event) => compareSemver(event.version, version) === null)) {
    return null
  }
  const limits = range.filter((event) => event.kind === 'limit')
  if (
    limits.length > 0 &&
    !limits.some((limit) => limit.version === '*' || semverOrder(version, limit.version) < 0)
  ) {
    return false
  }
  return range
    .filter((event) => event.kind !== 'limit')
    .toSorted((left, right) => semverOrder(left.version, right.version))
    .reduce((holds, event) => {
      const reached = semverOrder(version, event.version)
      if (event.kind === 'introduced') {
        return reached >= 0 || holds
      }
      if (event.kind === 'fixed') {
        return reached < 0 && holds
      }
      return reached <= 0 && holds
    }, false)
}

type RangeFields = Pick<FeedFinding, 'ecosystem' | 'ranges'>

/**
 * Whether OSV's ranges of a finding hold a version: in an ecosystem that follows SemVer, when any
 * range holds it. Null when they can't tell, such as without ranges or with versions that aren't
 * SemVer.
 */
function affectedAt(finding: RangeFields, version: string): boolean | null {
  const { ecosystem, ranges } = finding
  if (ranges === null || ranges.length === 0 || !SEMVER_ECOSYSTEMS.has(ecosystem)) {
    return null
  }
  const holds = new Set(ranges.map((range) => rangeHolds(range, version)))
  if (holds.has(true)) {
    return true
  }
  return holds.has(null) ? null : false
}

/**
 * The first version that fixes the span of a finding's ranges that holds a version, or null when
 * none of them ends after it.
 */
function rangeFix(finding: RangeFields, version: string): string | null {
  const [first = null] = (finding.ranges ?? [])
    .filter((range) => rangeHolds(range, version) === true)
    .flatMap((range) =>
      range.flatMap((event) =>
        event.kind === 'fixed' && semverOrder(event.version, version) > 0 ? [event.version] : [],
      ),
    )
    .toSorted(semverOrder)
  return first
}

/**
 * The first version OSV lists as fixed after the affected one that the finding's own ranges no
 * longer hold, as when an advisory's later range swallows a fix. Null when the ranges can't tell,
 * so `fixedIn` answers.
 */
function rangedFix(finding: FixFields & RangeFields): FixedIn | null {
  const { fixed, version } = finding
  if (affectedAt(finding, version) !== true) {
    return null
  }
  const later = fixed
    .filter((candidate) => semverOrder(candidate, version) > 0)
    .toSorted(semverOrder)
  if (later.length === 0) {
    return null
  }
  const first = later.find((candidate) => affectedAt(finding, candidate) !== true)
  if (first === undefined) {
    return {
      reason: `OSV's ranges still hold every version it lists as fixed after ${version}: ${later.join(', ')}.`,
      state: 'none',
    }
  }
  return affectedAt(finding, first) === false ? { state: 'available', version: first } : null
}

/**
 * The first version OSV lists as fixed after the affected one that the finding's ranges leave, else
 * `fixedIn`. The remediation steps name it as is, a commit included.
 */
function firstFix(finding: FixFields & RangeFields): FixedIn {
  return rangedFix(finding) ?? fixedIn(finding)
}

export { affectedAt, compareVersions, firstFix, fixedIn, rangeFix }
export type { FixedIn, FixFields, RangeFields }
