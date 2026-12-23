/*
 * Selects the results a report would publish from scanner results the caller supplied for the
 * bundle's images. Nothing here runs a scanner or calls GitHub: it takes the scanner's output, the
 * verified source evidence and the Dependabot alerts read before, and decides.
 *
 * Findings are grouped by advisory, package and the source location that accounts for them, so
 * five services built from one manifest line give one result and independent fixes stay apart.
 * Only high and critical findings of packages an image ships become candidates. A group that
 * Dependabot already reports is left to Dependabot; one it dismissed stays dismissed. A group
 * without a defensible location, or with an alert bomscan can't compare, is uncertain: it is shown
 * but never published, and it withholds the whole report, so a snapshot never drops a result it
 * can't account for.
 */
import { findingsOf } from '../../../packages/matching/src/osv-findings.ts'
import type { Finding, Severity } from '../../../packages/matching/src/osv-findings.ts'
import {
  family,
  normalizedName,
  packageKey,
} from '../../../packages/matching/src/package-identity.ts'
import { dependabotCovers, matchAlert } from './alerts.ts'
import type { DependabotAlert } from './alerts.ts'
import { versionKey } from './contract.ts'
import type { Bundle, EvidenceEntry, Reason, ScannerResults, SourceLocation } from './contract.ts'

/** The most results one report may hold. A larger snapshot is withheld whole, never truncated. */
const RESULT_LIMIT = 20

/** An evidence entry after reading its file at the build commit. */
type VerifiedEntry =
  | { readonly verified: true; readonly entry: EvidenceEntry }
  | { readonly verified: false; readonly entry: EvidenceEntry; readonly why: string }

type Outcome = 'candidate' | 'covered' | 'dismissed' | 'uncertain'

interface Group {
  /** The rule ID: the group's first GHSA identifier, else its first CVE, else its first ID. */
  readonly advisory: string
  readonly identifiers: readonly string[]
  readonly ecosystem: string
  readonly name: string
  readonly severity: Severity
  readonly summary: string
  readonly versions: readonly string[]
  readonly services: readonly string[]
  readonly images: readonly { service: string; reference: string }[]
  readonly fixed: readonly string[]
  /** The one version that fixes every installed version, when OSV's ranges say so. */
  readonly soleFix: string | null
  readonly location: SourceLocation | null
  readonly outcome: Outcome
  /** Why the group has its outcome, in bomscan's words. */
  readonly detail: string
  /** The alerts that decided the outcome, by number. */
  readonly alerts: readonly number[]
}

/** The alerts as read: all of them, or why they couldn't all be read. */
type AlertsRead =
  | { readonly ok: true; readonly alerts: readonly DependabotAlert[] }
  | { readonly ok: false; readonly reason: Reason }

interface Counts {
  /** Groups of shipped high and critical findings, the candidates' universe. */
  readonly groups: number
  readonly candidates: number
  readonly covered: number
  readonly dismissed: number
  readonly uncertain: number
  /** Shipped findings below high, by severity, which stay in bomscan. */
  readonly belowThreshold: Readonly<Record<'medium' | 'low' | 'unknown', number>>
  /** Package versions with findings that no image's SBOM lists. */
  readonly notShipped: number
  /** Dependabot alerts compared, of every state; null when they couldn't all be read. */
  readonly alerts: number | null
}

interface Selection {
  /** Whether the comparison ran over complete data: every reason is about the data, not the run. */
  readonly complete: boolean
  readonly publishable: boolean
  readonly reasons: readonly Reason[]
  readonly groups: readonly Group[]
  readonly counts: Counts
  readonly limit: number
  /** Services whose bundle does not say whether their SBOM is complete. */
  readonly unknownCoverage: readonly string[]
}

interface Occurrence {
  readonly finding: Finding
  readonly reference: string
  readonly service: string
}

/** Order by UTF-16 code units, which no locale changes, so reports sort the same on any runner. */
function byCode(a: string, b: string): number {
  if (a === b) {
    return 0
  }
  return a < b ? -1 : 1
}

function canonicalAdvisory(ids: readonly string[]): string {
  const sorted = ids.toSorted()
  return (
    sorted.find((id) => id.startsWith('GHSA-')) ??
    sorted.find((id) => id.startsWith('CVE-')) ??
    sorted[0] ??
    ''
  )
}

function rank(severity: Severity): number {
  return ['critical', 'high', 'medium', 'low', 'unknown'].indexOf(severity)
}

type Located =
  | { readonly ok: true; readonly location: SourceLocation; readonly manifests: readonly string[] }
  | { readonly ok: false; readonly why: string }

/** The one verified location that accounts for an occurrence, or why there is none. */
function locate(occurrence: Occurrence, evidence: readonly VerifiedEntry[]): Located {
  const { finding, service } = occurrence
  const key = packageKey(finding)
  const entries = evidence.filter(
    ({ entry }) =>
      entry.services.includes(service) &&
      packageKey(entry) === key &&
      (entry.versions === null || entry.versions.includes(finding.version)),
  )
  if (entries.length === 0) {
    return { ok: false, why: 'no source evidence names this package for the service' }
  }
  const failed = entries.find((item) => !item.verified)
  if (failed !== undefined) {
    return {
      ok: false,
      why: `the source evidence does not hold at the build commit: ${failed.why}`,
    }
  }
  const places = new Set(
    entries.map(({ entry }) => `${entry.location.path}:${String(entry.location.line)}`),
  )
  const [first] = entries
  if (first === undefined || places.size > 1) {
    return { ok: false, why: 'more than one source location accounts for this package' }
  }
  return {
    location: first.entry.location,
    manifests: [
      ...new Set([first.entry.location.path, ...entries.flatMap(({ entry }) => entry.manifests)]),
    ].toSorted(),
    ok: true,
  }
}

interface Draft {
  readonly advisory: string
  readonly occurrences: Occurrence[]
  located: Located
}

/** Compares a located group with Dependabot's alerts. */
function compare(
  draft: Draft,
  located: Extract<Located, { ok: true }>,
  alerts: readonly DependabotAlert[],
): { readonly outcome: Outcome; readonly detail: string; readonly alerts: readonly number[] } {
  const [{ finding } = { finding: undefined }] = draft.occurrences
  if (finding === undefined || !dependabotCovers(finding.ecosystem)) {
    return {
      alerts: [],
      detail: 'Dependabot does not alert on this ecosystem.',
      outcome: 'candidate',
    }
  }
  const target = {
    ecosystem: finding.ecosystem,
    identifiers: new Set(
      draft.occurrences.flatMap(({ finding: found }) =>
        [...found.ids, ...(found.aliases ?? [])].map((id) => id.toUpperCase()),
      ),
    ),
    manifests: located.manifests,
    name: finding.name,
    versions: [...new Set(draft.occurrences.map(({ finding: found }) => found.version))],
  }
  const matches = alerts.map((alert) => ({ alert, match: matchAlert(alert, target) }))
  const matched = matches.filter(({ match }) => match.kind === 'match').map(({ alert }) => alert)
  const open = matched.filter((alert) => alert.state === 'open')
  if (open.length > 0) {
    return {
      alerts: open.map((alert) => alert.number),
      detail: 'Dependabot already reports it.',
      outcome: 'covered',
    }
  }
  const dismissed = matched.filter(
    (alert) => alert.state === 'dismissed' || alert.state === 'auto_dismissed',
  )
  if (dismissed.length > 0) {
    return {
      alerts: dismissed.map((alert) => alert.number),
      detail: 'Dependabot has a dismissed alert for it, which bomscan respects.',
      outcome: 'dismissed',
    }
  }
  const ambiguous = matches.flatMap(({ match }) => (match.kind === 'ambiguous' ? [match.why] : []))
  if (ambiguous.length > 0) {
    return {
      alerts: matches
        .filter(({ match }) => match.kind === 'ambiguous')
        .map(({ alert }) => alert.number),
      detail: `Uncertain overlap with Dependabot: ${ambiguous.join('; ')}.`,
      outcome: 'uncertain',
    }
  }
  const fixed = matched.filter((alert) => alert.state === 'fixed').map((alert) => alert.number)
  const elsewhere = matches
    .filter(({ match }) => match.kind === 'elsewhere')
    .map(({ alert }) => alert.number)
  const notes = [
    ...(fixed.length > 0 ? ['A fixed Dependabot alert does not cover this recurrence.'] : []),
    ...(elsewhere.length > 0 ? ['Dependabot reports the advisory for other manifests only.'] : []),
  ]
  return {
    alerts: [...fixed, ...elsewhere].toSorted((a, b) => a - b),
    detail: notes.length > 0 ? notes.join(' ') : 'Dependabot has no alert for it.',
    outcome: 'candidate',
  }
}

function groupOf(draft: Draft, alerts: readonly DependabotAlert[] | null): Group {
  const findings = draft.occurrences.map(({ finding }) => finding)
  const [first] = findings.toSorted((a, b) => byCode(a.version, b.version))
  if (first === undefined) {
    throw new Error('A group has no findings.')
  }
  const soles = new Set(findings.map((finding) => finding.soleFix))
  const [sole = null] = soles
  const located = draft.located
  let decided: {
    readonly outcome: Outcome
    readonly detail: string
    readonly alerts: readonly number[]
  }
  if (!located.ok) {
    decided = {
      alerts: [],
      detail: `No defensible source location: ${located.why}.`,
      outcome: 'uncertain',
    }
  } else if (alerts === null) {
    decided = {
      alerts: [],
      detail: 'Not compared: the Dependabot alerts could not be read.',
      outcome: 'uncertain',
    }
  } else {
    decided = compare(draft, located, alerts)
  }
  return {
    advisory: draft.advisory,
    alerts: decided.alerts,
    detail: decided.detail,
    ecosystem: first.ecosystem,
    fixed: [...new Set(findings.flatMap((finding) => finding.fixed))].toSorted(),
    identifiers: [
      ...new Set(findings.flatMap((finding) => [...finding.ids, ...(finding.aliases ?? [])])),
    ].toSorted(),
    images: [
      ...new Map(
        draft.occurrences.map(({ service, reference }) => [service, { service, reference }]),
      ).values(),
    ].toSorted((a, b) => byCode(a.service, b.service)),
    location: located.ok ? located.location : null,
    name: first.name,
    outcome: decided.outcome,
    services: [...new Set(draft.occurrences.map(({ service }) => service))].toSorted(),
    severity:
      findings.map((finding) => finding.severity).toSorted((a, b) => rank(a) - rank(b))[0] ??
      'unknown',
    soleFix: soles.size === 1 ? sole : null,
    summary: findings.map((finding) => finding.summary).find((summary) => summary !== '') ?? '',
    versions: [...new Set(findings.map((finding) => finding.version))].toSorted(),
  }
}

/** The order of groups in the report, the summary and the SARIF file. */
function compareGroups(a: Group, b: Group): number {
  return (
    byCode(a.advisory, b.advisory) ||
    byCode(family(a.ecosystem), family(b.ecosystem)) ||
    byCode(normalizedName(a.ecosystem, a.name), normalizedName(b.ecosystem, b.name)) ||
    byCode(a.location?.path ?? '', b.location?.path ?? '') ||
    (a.location?.line ?? 0) - (b.location?.line ?? 0)
  )
}

interface SelectInput {
  readonly bundle: Bundle
  readonly results: ScannerResults
  readonly evidence: readonly VerifiedEntry[]
  readonly alerts: AlertsRead
  /** Reasons found before selection, such as inconsistent inputs or unreadable sources. */
  readonly reasons: readonly Reason[]
}

function select(input: SelectInput): Selection {
  const { bundle, results, evidence } = input
  const shipped = new Map(bundle.images.map((image) => [image.service, image]))
  const notShipped = new Set<string>()
  // Keep the scanner's severity and aliases for each image until the fix groups are known.
  const findings = results.images
    .toSorted((a, b) => byCode(a.service, b.service))
    .flatMap((image) => {
      const source = shipped.get(image.service)
      if (image.status !== 'complete' || source === undefined) {
        return []
      }
      return findingsOf(image.osv, (_path, identity) => {
        const key = versionKey(identity.ecosystem, identity.name, identity.version)
        if (!source.packages.has(key)) {
          notShipped.add(key)
          return null
        }
        return { kind: 'image', path: image.service, scope: null }
      }).map((finding) => ({ finding, service: image.service, reference: source.reference }))
    })
  const belowThreshold = { low: 0, medium: 0, unknown: 0 }
  const drafts = new Map<string, Draft>()
  for (const occurrence of findings) {
    const { finding, service } = occurrence
    const { severity } = finding
    if (severity !== 'critical' && severity !== 'high') {
      belowThreshold[severity] += 1
      continue
    }
    const advisory = canonicalAdvisory(finding.ids)
    const located = locate(occurrence, evidence)
    const place = located.ok
      ? `${located.location.path}\u0000${String(located.location.line)}`
      : `\u0001${service}`
    const key = `${advisory}\u0000${packageKey(finding)}\u0000${place}`
    const draft = drafts.get(key)
    if (draft === undefined) {
      drafts.set(key, { advisory, located, occurrences: [occurrence] })
    } else {
      draft.occurrences.push(occurrence)
      if (draft.located.ok && located.ok) {
        draft.located = {
          ...draft.located,
          manifests: [...new Set([...draft.located.manifests, ...located.manifests])],
        }
      }
    }
  }
  const alerts = input.alerts.ok ? input.alerts.alerts : null
  const groups = [...drafts.values()].map((draft) => groupOf(draft, alerts)).toSorted(compareGroups)
  const count = (outcome: Outcome): number =>
    groups.filter((group) => group.outcome === outcome).length
  const counts: Counts = {
    alerts: input.alerts.ok ? input.alerts.alerts.length : null,
    belowThreshold,
    candidates: count('candidate'),
    covered: count('covered'),
    dismissed: count('dismissed'),
    groups: groups.length,
    notShipped: notShipped.size,
    uncertain: count('uncertain'),
  }
  const reasons = [...input.reasons, ...(input.alerts.ok ? [] : [input.alerts.reason])]
  if (reasons.length === 0 && counts.uncertain > 0) {
    reasons.push({
      code: 'uncertain-results',
      message: `${String(counts.uncertain)} group(s) are uncertain; publishing without them could close their alerts.`,
    })
  }
  const complete = reasons.length === 0
  if (complete && counts.candidates > RESULT_LIMIT) {
    reasons.push({
      code: 'over-limit',
      message: `${String(counts.candidates)} results exceed the limit of ${String(RESULT_LIMIT)}. The entire upload was withheld.`,
    })
  }
  return {
    complete,
    counts,
    groups,
    limit: RESULT_LIMIT,
    publishable: reasons.length === 0,
    reasons,
    unknownCoverage: bundle.images
      .filter((image) => image.coverage === null)
      .map((image) => image.service)
      .toSorted(byCode),
  }
}

export { select }
export type { AlertsRead, Group, Outcome, Selection, VerifiedEntry }
