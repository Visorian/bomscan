import type { FindingLocation, Severity } from '../../packages/matching/src/osv-findings.ts'
/*
 * Each filter in Findings counts the results left by the other filters. Options keep their
 * order and stay visible even when their count drops to zero.
 */
import type { FeedFinding, FeedRepository, FindingsFeed } from '../../shared/findings-model.ts'
import { storageKeyLabel } from '../../shared/import-keys.ts'
import type { Evidence } from './findings-order.ts'
import {
  evidenceOf,
  evidenceLabels,
  evidenceLevels,
  tierOf,
  releasedFix,
  severities,
} from './findings-order.ts'

/**
 * The types overlap. A package can be a dev dependency, satisfy a peer and ship in an image.
 */
type ScopeState = 'runtime' | 'dev' | 'peer' | 'image'
type FixState = 'available' | 'unreleased' | 'none' | 'unknown'

const scopeStates: readonly ScopeState[] = ['runtime', 'dev', 'peer', 'image']
const fixStates: readonly FixState[] = ['available', 'unreleased', 'none', 'unknown']
const scopeLabels: Readonly<Record<ScopeState, string>> = {
  dev: 'Dev dependencies',
  image: 'Image packages',
  peer: 'Peer dependencies',
  runtime: 'Dependencies',
}
const fixLabels: Readonly<Record<FixState, string>> = {
  available: 'Fix released',
  none: 'No fix published',
  unknown: 'Fix order unknown',
  unreleased: 'Fix not released yet',
}

/** What the filters have picked; a service is `repository service`. */
interface Picks {
  readonly repository: string | null
  readonly service: string | null
  readonly severity: Severity | null
  readonly ecosystem: string | null
  readonly scope: ScopeState | null
  readonly evidence: Evidence | null
  readonly fix: FixState | null
}
type Facet = keyof Picks

const text = new Intl.Collator('en')

const noPicks: Picks = {
  ecosystem: null,
  evidence: null,
  fix: null,
  repository: null,
  scope: null,
  service: null,
  severity: null,
}

interface Option<Value, Count extends number | null = number> {
  readonly value: Value
  readonly label: string
  readonly count: Count
  readonly picked: boolean
}

interface Facets {
  readonly repositories: readonly Option<string, number | null>[]
  readonly services: readonly Option<string>[]
  readonly severities: readonly Option<Severity>[]
  readonly ecosystems: readonly Option<string>[]
  readonly scopes: readonly Option<ScopeState>[]
  readonly evidence: readonly Option<Evidence>[]
  readonly fixes: readonly Option<FixState>[]
  /** The findings all picks together allow. */
  readonly findings: readonly FeedFinding[]
  /** The picks that still hold: one lapses when nothing in scope has it. */
  readonly picks: Picks
}

const hasScope: Readonly<Record<ScopeState, (finding: FeedFinding) => boolean>> = {
  dev: (finding) =>
    finding.locations.some((place) => place.kind === 'lockfile' && place.scope === 'dev'),
  image: (finding) => finding.locations.some((place) => place.kind === 'image'),
  peer: (finding) =>
    finding.locations.some((place) => place.kind === 'lockfile' && place.peer === true),
  runtime: (finding) =>
    finding.locations.some((place) => place.kind === 'lockfile' && place.scope !== 'dev'),
}

/** Describe a lockfile occurrence in details, the table and copied prompts. */
function dependencyLabel(place: Pick<FindingLocation, 'scope' | 'peer'>): string {
  if (place.scope === null) {
    return place.peer === true ? 'peer dependency' : 'unknown dependency type'
  }
  if (place.peer === true) {
    return place.scope === 'dev' ? 'dev and peer dependency' : 'runtime and peer dependency'
  }
  return place.scope === 'dev' ? 'dev dependency' : 'runtime dependency'
}

/** Every scope state that applies to a finding, in the filter's order. */
function scopesOf(finding: FeedFinding): ScopeState[] {
  return scopeStates.filter((state) => hasScope[state](finding))
}

function fixState(finding: FeedFinding): FixState {
  return releasedFix(finding).state
}

/** The ecosystem without its release, such as `Debian` for `Debian:13`. */
function ecosystemOf(finding: Pick<FeedFinding, 'ecosystem'>): string {
  const release = finding.ecosystem.indexOf(':')
  const base = release === -1 ? finding.ecosystem : finding.ecosystem.slice(0, release)
  return base === '' ? 'Unknown' : base
}

function serviceKey(repository: string, service: string): string {
  return `${repository} ${service}`
}

function serviceKeys(finding: FeedFinding): string[] {
  return finding.locations
    .filter((place) => place.kind === 'image')
    .map((place) => serviceKey(finding.repository, place.path))
}

const facetNames: readonly Facet[] = [
  'repository',
  'service',
  'severity',
  'ecosystem',
  'scope',
  'fix',
  'evidence',
]

function byCount<Value>(values: readonly Value[], of: (value: Value) => string): string[] {
  const counts = new Map<string, number>()
  for (const value of values) {
    counts.set(of(value), (counts.get(of(value)) ?? 0) + 1)
  }
  return [...counts.keys()].toSorted(
    (left, right) =>
      (counts.get(right) ?? 0) - (counts.get(left) ?? 0) || text.compare(left, right),
  )
}

/** Each service of the repositories' images, named by service alone unless two repositories share it. */
function serviceOptions(
  repositories: readonly FeedRepository[],
): { readonly value: string; readonly label: string }[] {
  const all = repositories.flatMap((entry) =>
    entry.images.map((image) => ({ repository: entry.repository, service: image.service })),
  )
  const shared = new Set(
    all
      .map((entry) => entry.service)
      .filter((service, index, list) => list.indexOf(service) !== index),
  )
  return all.map((entry) => ({
    label: shared.has(entry.service)
      ? `${entry.service} (${storageKeyLabel(entry.repository)})`
      : entry.service,
    value: serviceKey(entry.repository, entry.service),
  }))
}

function hold<Value>(values: readonly Value[], value: Value | null): Value | null {
  return value !== null && values.includes(value) ? value : null
}

function named<Value extends string>(
  values: readonly Value[],
  label: (value: Value) => string = (value) => value,
): { readonly value: Value; readonly label: string }[] {
  return values.map((value) => ({ label: label(value), value }))
}

/** The faceted filters over the findings, with the picks that still hold. */
function findingFacets(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
  requested: Picks,
): Facets {
  const services = serviceOptions(repositories)
  const byName = new Map(repositories.map((entry) => [entry.repository, entry]))
  const levels = new Map(
    findings.map((finding) => [
      finding,
      evidenceOf(tierOf(finding, byName.get(finding.repository))),
    ]),
  )
  const values: Readonly<Record<Facet, (finding: FeedFinding) => readonly string[]>> = {
    ecosystem: (finding) => [ecosystemOf(finding)],
    evidence: (finding) => [levels.get(finding) ?? 'declared'],
    fix: (finding) => [fixState(finding)],
    repository: (finding) => [finding.repository],
    scope: (finding) =>
      scopesOf(finding).filter((value) => value !== 'image' || levels.get(finding) === 'shipped'),
    service: serviceKeys,
    severity: (finding) => [finding.severity],
  }
  const scope = {
    ecosystem: byCount(findings, ecosystemOf),
    fix: fixStates.filter((state) => findings.some((finding) => fixState(finding) === state)),
    repository: repositories.map((entry) => entry.repository),
    scope: scopeStates,
    service: services.map((entry) => entry.value),
    severity: severities.filter((level) => findings.some((finding) => finding.severity === level)),
  }
  const picks: Picks = {
    ecosystem: hold(scope.ecosystem, requested.ecosystem),
    evidence: hold(evidenceLevels, requested.evidence),
    fix: hold(scope.fix, requested.fix),
    repository: hold(scope.repository, requested.repository),
    scope: hold(scope.scope, requested.scope),
    service: hold(scope.service, requested.service),
    severity: hold(scope.severity, requested.severity),
  }
  function allows(finding: FeedFinding, except: Facet | null): boolean {
    return facetNames.every((facet) => {
      const value = picks[facet]
      return facet === except || value === null || values[facet](finding).includes(value)
    })
  }

  function optionsOf<Value extends string>(
    facet: Facet,
    options: readonly { readonly value: Value; readonly label: string }[],
  ): Option<Value>[] {
    const allowed = findings.filter((finding) => allows(finding, facet))
    return options.map(({ label, value }) => ({
      count: allowed.filter((finding) => values[facet](finding).includes(value)).length,
      label,
      picked: picks[facet] === value,
      value,
    }))
  }
  return {
    evidence: optionsOf(
      'evidence',
      named(evidenceLevels, (level) => evidenceLabels[level]),
    ),
    ecosystems: optionsOf('ecosystem', named(scope.ecosystem)),
    findings: findings.filter((finding) => allows(finding, null)),
    fixes: optionsOf(
      'fix',
      named(scope.fix, (state) => fixLabels[state]),
    ),
    picks,
    repositories: optionsOf('repository', named(scope.repository, storageKeyLabel)).map(
      ({ value, label, picked, count }, index) => ({
        value,
        label,
        picked,
        count: repositories[index]?.matchedAt === null ? null : count,
      }),
    ),
    scopes: optionsOf(
      'scope',
      named(scope.scope, (state) => scopeLabels[state]),
    ),
    services: optionsOf('service', services),
    severities: optionsOf('severity', named(scope.severity)),
  }
}

type SeverityCounts = Readonly<Record<Severity, number>>

/** The count strip: findings by severity, overall and per repository; ignored ones apart. */
interface FindingCounts {
  readonly total: number
  readonly ignored: number
  readonly severities: SeverityCounts
  readonly repositories: readonly {
    readonly repository: string
    readonly total: number | null
    readonly severities: SeverityCounts
  }[]
}

function severityCounts(findings: readonly FeedFinding[]): SeverityCounts {
  const rated = (level: Severity): number =>
    findings.filter((finding) => finding.severity === level).length
  return {
    critical: rated('critical'),
    high: rated('high'),
    low: rated('low'),
    medium: rated('medium'),
    unknown: rated('unknown'),
  }
}

/** A saved pick with no scan record has an unknown count. Whole owners need discovery first. */
function pendingRepositories(feed: FindingsFeed): string[] {
  const { selection, repositories } = feed
  const names = new Set([...selection.repositories, ...(selection.publicRepositories ?? [])])
  for (const entry of repositories) {
    names.delete(entry.repository.toLowerCase())
  }
  return [...names].toSorted()
}

/** Counts of the open findings, those CI doesn't ignore, by severity and repository. */
function findingCounts(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
): FindingCounts {
  const open = findings.filter((finding) => finding.ignored === null)
  return {
    ignored: findings.length - open.length,
    repositories: repositories.map((entry) => {
      const own = open.filter((finding) => finding.repository === entry.repository)
      return {
        repository: entry.repository,
        severities: severityCounts(own),
        total: entry.matchedAt === null ? null : own.length,
      }
    }),
    severities: severityCounts(open),
    total: open.length,
  }
}

const WHITESPACE = /\s+/u

/**
 * The findings whose package, version, advisory, CVE, summary or repository contain every word of
 * the search, ignoring case.
 */
function searchFindings(findings: readonly FeedFinding[], search: string): readonly FeedFinding[] {
  const words = search
    .toLowerCase()
    .split(WHITESPACE)
    .filter((word) => word !== '')
  if (words.length === 0) {
    return findings
  }
  return findings.filter((finding) => {
    const haystack = [
      finding.name,
      finding.version,
      finding.repository,
      finding.summary,
      ...finding.ids,
      ...finding.cves,
    ]
      .join(' ')
      .toLowerCase()
    return words.every((word) => haystack.includes(word))
  })
}

export {
  dependencyLabel,
  ecosystemOf,
  findingCounts,
  findingFacets,
  fixLabels,
  fixState,
  noPicks,
  pendingRepositories,
  scopeLabels,
  scopesOf,
  searchFindings,
  severityCounts,
}
export type { Facet, Facets, FindingCounts, Option, Picks }
