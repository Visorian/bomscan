import {
  affectedAt,
  compareVersions,
  rangeFix,
} from '../../packages/matching/src/fixed-versions.ts'
import type { FindingLocation, Severity } from '../../packages/matching/src/osv-findings.ts'
import { compareVersions as compareSemver } from '../../packages/matching/src/version-range.ts'
/*
 * The package view and the copyable prompt group advisories by repository and package version.
 * Each group names the upgrade that fixes the most advisories.
 */
import type { FeedFinding, FeedRepository } from '../../shared/findings-model.ts'
import type { RemediationState } from '../../shared/remediation-model.ts'
import { remediationRank } from '../components/findings/finding-row.ts'
import { severityCounts } from './findings-filters.ts'
import { tierOf, imageEvidence, releasedFix, severityRank, tierRank } from './findings-order.ts'
import type { Tier } from './findings-order.ts'
import { isRelease } from './releases.ts'

/**
 * What upgrading a package version fixes: a released fix of its advisories that OSV's ranges leave
 * as many of them as they can, and the advisories that upgrade fixes. A pre-release or a commit is
 * never recommended; an advisory fixed only in one after the upgrade is named as unreleased.
 */
interface GroupFix {
  /** A release OSV lists as fixing one of the advisories after the installed one. */
  readonly upgrade: string | null
  /** Advisories the upgrade fixes, including those first fixed in an unreleased version before it. */
  readonly fixes: number
  /** Advisories fixed only in a pre-release or a commit after the upgrade, with that version. */
  readonly unreleased: readonly { readonly advisory: string; readonly version: string }[]
  /** Advisories whose fixed versions bomscan can't order against the installed one. */
  readonly unknown: number
  readonly total: number
}

/** One package version in one repository, and every advisory it has there. */
interface FindingGroup {
  readonly key: string
  readonly repository: string
  readonly ecosystem: string
  readonly name: string
  readonly version: string
  /** In the page's order, most severe first. */
  readonly findings: readonly FeedFinding[]
  /** The most severe advisory's severity. */
  readonly severity: Severity
  readonly severities: Readonly<Record<Severity, number>>
  /** The most exposed place it occurs: image, resolved dependency, runtime or dev declaration. */
  readonly tier: Tier
  /** Sources at the strongest evidence level. */
  readonly services: readonly string[]
  /** Lockfiles that declare it, with the dependency types recorded in each. */
  readonly lockfiles: readonly FindingLocation[]
  readonly fix: GroupFix
  /** The remediation most of its advisories share; ties go to the more actionable state. */
  readonly remediation: RemediationState
  /** Advisories CI ignores. */
  readonly ignored: number
}

const text = new Intl.Collator('en')

type GroupFixFields = Pick<
  FeedFinding,
  'advisory' | 'ecosystem' | 'fixed' | 'ranges' | 'soleFix' | 'version'
>

type Verdict =
  | { readonly state: 'fixed' | 'none' | 'unknown' }
  | { readonly state: 'unreleased'; readonly version: string }

/**
 * Starts from the highest released first fix of the advisories. Where OSV's ranges say an advisory
 * with a released fix still affects that version, as when it has a backport on each release line,
 * the upgrade moves to the next released fix any advisory lists, until none of them is affected or
 * none is left; one that fixes none of them is no upgrade. An advisory whose ranges can't tell, such
 * as one stored before bomscan kept them, counts as fixed when its first fix comes no later than
 * the upgrade.
 */
function groupFix(findings: readonly GroupFixFields[]): GroupFix {
  const ecosystem = findings[0]?.ecosystem ?? ''
  const installed = findings[0]?.version ?? ''
  const found = findings.map((finding) => ({
    advisory: finding.advisory,
    finding,
    fix: releasedFix(finding),
    // The ranges decide only when they hold the installed version, as the scanner's match does.
    ranged: affectedAt(finding, installed) === true,
  }))
  // Only an advisory that a release leaves moves the upgrade; one no release fixes can't.
  const movers = found.filter((entry) => entry.ranged && entry.fix.state === 'available')
  const start =
    found
      .flatMap(({ fix }) => (fix.state === 'available' ? [fix.version] : []))
      .toSorted((left, right) => compareVersions(left, right, ecosystem))
      .at(-1) ?? null
  const affects = (version: string): boolean =>
    movers.some((entry) => affectedAt(entry.finding, version) === true)
  const later = (version: string): string[] =>
    [...new Set(findings.flatMap((finding) => finding.fixed))]
      .filter(
        (candidate) =>
          isRelease(candidate, ecosystem) && (compareSemver(candidate, version) ?? 0) > 0,
      )
      .toSorted((left, right) => compareSemver(left, right) ?? 0)
  const upgrade =
    start === null || !affects(start)
      ? start
      : (later(start).find((candidate) => !affects(candidate)) ?? later(start).at(-1) ?? start)
  const verdicts = found.map(({ finding, fix, ranged }): Verdict => {
    const affected = ranged && upgrade !== null ? affectedAt(finding, upgrade) : null
    if (upgrade !== null && affected !== null) {
      if (!affected) {
        return { state: 'fixed' }
      }
      const next = rangeFix(finding, upgrade)
      return next === null || isRelease(next, ecosystem)
        ? { state: 'none' }
        : { state: 'unreleased', version: next }
    }
    if (fix.state === 'available' || fix.state === 'unreleased') {
      return upgrade !== null && compareVersions(fix.version, upgrade, ecosystem) <= 0
        ? { state: 'fixed' }
        : { state: 'unreleased', version: fix.version }
    }
    return { state: fix.state }
  })
  const fixes = verdicts.filter((verdict) => verdict.state === 'fixed').length
  return {
    fixes,
    total: findings.length,
    unknown: verdicts.filter((verdict) => verdict.state === 'unknown').length,
    unreleased: verdicts.flatMap((verdict, index) =>
      verdict.state === 'unreleased'
        ? [{ advisory: found[index]?.advisory ?? '', version: verdict.version }]
        : [],
    ),
    // A release that every advisory's ranges still hold is no advice.
    upgrade: fixes === 0 ? null : upgrade,
  }
}

function groupKey(finding: FeedFinding): string {
  return `${finding.repository} ${finding.ecosystem} ${finding.name} ${finding.version}`
}

function commonRemediation(findings: readonly FeedFinding[]): RemediationState {
  const counts = new Map<RemediationState, number>()
  for (const finding of findings) {
    const { state } = finding.remediation
    counts.set(state, (counts.get(state) ?? 0) + 1)
  }
  const [best = 'unknown'] = [...counts.keys()].toSorted(
    (left, right) =>
      (counts.get(right) ?? 0) - (counts.get(left) ?? 0) ||
      remediationRank[left] - remediationRank[right],
  )
  return best
}

/**
 * Order package versions by exposure, then by their most severe advisory, then by advisory count.
 */
function groupFindings(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
): FindingGroup[] {
  const byName = new Map(repositories.map((entry) => [entry.repository, entry]))
  const buckets = new Map<string, FeedFinding[]>()
  for (const finding of findings) {
    const key = groupKey(finding)
    const bucket = buckets.get(key)
    if (bucket === undefined) {
      buckets.set(key, [finding])
    } else {
      bucket.push(finding)
    }
  }
  const groups = [...buckets].flatMap(([key, members]): FindingGroup[] => {
    const ordered = members.toSorted(
      (left, right) => severityRank[left.severity] - severityRank[right.severity],
    )
    const [first] = ordered
    if (first === undefined) {
      return []
    }
    const repository = byName.get(first.repository)
    const tier = ordered
      .map((finding) => tierOf(finding, repository))
      .reduce((best, next) => (tierRank[next] < tierRank[best] ? next : best))
    const places = ordered.flatMap((finding) => finding.locations)
    const lockfiles = new Map<string, FindingLocation>()
    for (const place of places) {
      if (place.kind === 'lockfile' && !lockfiles.has(place.path)) {
        lockfiles.set(place.path, place)
      }
    }
    return [
      {
        ecosystem: first.ecosystem,
        findings: ordered,
        fix: groupFix(ordered),
        ignored: ordered.filter((finding) => finding.ignored !== null).length,
        key,
        lockfiles: [...lockfiles.values()],
        name: first.name,
        remediation: commonRemediation(ordered),
        repository: first.repository,
        services: [
          ...new Set(
            places
              .filter(
                (place) =>
                  place.kind === 'image' &&
                  (tier !== 'image' || imageEvidence(repository, place.path)),
              )
              .map((place) => place.path),
          ),
        ],
        severities: severityCounts(ordered),
        severity: first.severity,
        tier,
        version: first.version,
      },
    ]
  })
  return groups.toSorted(
    (left, right) =>
      tierRank[left.tier] - tierRank[right.tier] ||
      severityRank[left.severity] - severityRank[right.severity] ||
      right.findings.length - left.findings.length ||
      text.compare(left.repository, right.repository) ||
      text.compare(left.name, right.name) ||
      compareVersions(left.version, right.version, left.ecosystem),
  )
}

export { groupFindings, groupFix, groupKey }
export type { FindingGroup, GroupFix }
