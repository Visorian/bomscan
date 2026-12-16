/*
 * How exposed a finding is and the table's order: what an image of the scanned build ships first,
 * then what a lockfile declares for runtime without the image inventory showing it, then what only
 * development needs, each by severity. An inventory that is missing or stale leaves "not in an
 * image" unknown, and even a read one can't prove absence: bundles can lose package identities.
 */
import type { FeedFinding, FeedRepository } from '../../shared/findings-model.ts'
import { compareVersions, firstFix, fixedIn } from '../../shared/fixed-versions.ts'
import type { FixedIn, FixFields, RangeFields } from '../../shared/fixed-versions.ts'
import type { Severity } from '../../shared/osv-findings.ts'
import { isRelease } from './releases.ts'

type Tier = 'image' | 'runtime' | 'dev'
type Observation = 'observed' | 'not-observed' | 'unknown'

/** Where a finding stands: its tier, whether an image shows it, and what limits that answer. */
interface Exposure {
  readonly tier: Tier
  readonly observation: Observation
  readonly note: string
}

const tierRank: Readonly<Record<Tier, number>> = { dev: 2, image: 0, runtime: 1 }
const severityRank: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  low: 3,
  medium: 2,
  unknown: 4,
}

const text = new Intl.Collator('en')

/**
 * What the page's upgrade advice may name: `firstFix`, with a fix that is a pre-release or a
 * commit, such as a Go pseudo-version, marked unreleased.
 */
type ReleasedFix = FixedIn | { readonly state: 'unreleased'; readonly version: string }

function releasedFix(finding: FixFields & RangeFields): ReleasedFix {
  const fix = firstFix(finding)
  return fix.state === 'available' && !isRelease(fix.version, finding.ecosystem)
    ? { state: 'unreleased', version: fix.version }
    : fix
}

/** The fixed version, when one is known to follow the affected one. */
function fixVersion(finding: FixFields): string | null {
  const fix = fixedIn(finding)
  return fix.state === 'available' ? fix.version : null
}

function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`
}

/** Images of the finding's repository that ship it, by service. */
function services(finding: FeedFinding): string[] {
  return finding.locations.filter((place) => place.kind === 'image').map((place) => place.path)
}

/** Whether a lockfile needs it to run: any location that is runtime, or whose scope is unknown. */
function declaredForRuntime(finding: FeedFinding): boolean {
  return finding.locations.some((place) => place.kind === 'lockfile' && place.scope !== 'dev')
}

/** What the repository's image inventory can say about a package it doesn't list. */
function unobserved(repository: FeedRepository | undefined): Omit<Exposure, 'tier'> {
  if (repository === undefined || repository.imageState === 'none') {
    return {
      note: 'No image inventory was read, so whether an image ships it is unknown.',
      observation: 'unknown',
    }
  }
  if (repository.imageState === 'stale') {
    return {
      note: `The last image read failed, so the stored inventory may be out of date: ${repository.imageError ?? 'no reason given'}.`,
      observation: 'unknown',
    }
  }
  const unmatched = repository.images.reduce((total, image) => total + image.unmatched, 0)
  const limits = [
    repository.contract === 'bomscan-engine'
      ? 'bomscan computed the inventory by rebuilding the Dockerfiles, which can resolve other versions than an earlier image'
      : '',
    unmatched > 0 ? `${plural(unmatched, 'component')} had no identity OSV can match` : '',
    'bundles can lose package names and versions',
  ].filter((limit) => limit !== '')
  return {
    note: `Not in the image inventory of the scanned build. That doesn't prove the images lack it: ${limits.join('; ')}.`,
    observation: 'not-observed',
  }
}

/** The services of a repository's images whose SBOMs bomscan computed. */
function computedServices(repository: FeedRepository | undefined): Set<string> {
  return new Set(
    (repository?.images ?? []).filter((image) => image.computed).map((image) => image.service),
  )
}

function exposure(finding: FeedFinding, repository: FeedRepository | undefined): Exposure {
  const shipped = services(finding)
  if (shipped.length > 0) {
    const rebuilt = computedServices(repository)
    const named = shipped.map((service) =>
      rebuilt.has(service) ? `${service} (computed image)` : service,
    )
    const note = shipped.some((service) => rebuilt.has(service))
      ? ' bomscan computed that inventory by rebuilding the Dockerfile; nothing attests it, and Inventory lists the limits.'
      : ''
    return { note: `Ships in ${named.join(', ')}.${note}`, observation: 'observed', tier: 'image' }
  }
  return { tier: declaredForRuntime(finding) ? 'runtime' : 'dev', ...unobserved(repository) }
}

/** The findings in the table's order: by tier, then severity, then repository and package. */
function orderFindings(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
): FeedFinding[] {
  const byName = new Map(repositories.map((entry) => [entry.repository, entry]))
  const tiers = new Map(
    findings.map((finding) => [
      finding.key,
      tierRank[exposure(finding, byName.get(finding.repository)).tier],
    ]),
  )
  return findings.toSorted(
    (left, right) =>
      (tiers.get(left.key) ?? 0) - (tiers.get(right.key) ?? 0) ||
      severityRank[left.severity] - severityRank[right.severity] ||
      text.compare(left.repository, right.repository) ||
      text.compare(left.name, right.name) ||
      compareVersions(left.version, right.version, left.ecosystem) ||
      text.compare(left.advisory, right.advisory) ||
      text.compare(left.key, right.key),
  )
}

export {
  computedServices,
  exposure,
  fixVersion,
  orderFindings,
  plural,
  releasedFix,
  services,
  severityRank,
  tierRank,
}
export { severities } from '../../shared/findings-model.ts'
export type { Exposure, Observation, ReleasedFix, Tier }
