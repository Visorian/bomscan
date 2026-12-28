/*
 * The Findings list's sort, shared by both views: the package versions and the advisory table.
 * Without one, both keep the exposure-first order. A key the current view lacks falls back to it,
 * so switching views never shows a sort that isn't applied.
 */
import { compareVersions } from '../../packages/matching/src/fixed-versions.ts'
import { remediationRank, repositoryLabel } from '../components/findings/finding-row.ts'
import type { FindingGroup } from './finding-groups.ts'
import { severityRank, tierRank } from './findings-order.ts'

type FindingsView = 'groups' | 'advisories'
const sortKeys = {
  advisories: ['severity', 'package', 'advisory', 'where', 'fix', 'repository'],
  groups: ['package', 'where', 'severity', 'advisories', 'fix', 'repository'],
} as const
type SortKey = (typeof sortKeys)[FindingsView][number]

/** Ascending reads least severe, fewest, A to Z, least exposed or most actionable first. */
interface FindingsSort {
  readonly key: SortKey
  readonly desc: boolean
}

const sortNames: Readonly<Record<SortKey, string>> = {
  advisories: 'Advisories',
  advisory: 'Advisory',
  fix: 'Remediation',
  package: 'Package',
  repository: 'Repository',
  severity: 'Severity',
  where: 'Evidence',
}

const text = new Intl.Collator('en')

/** The sort a view applies: null, the page's order, when the view has no such key. */
function sortIn(view: FindingsView, sort: FindingsSort | null): FindingsSort | null {
  return sort !== null && sortKeys[view].some((key) => key === sort.key) ? sort : null
}

function nextSort(current: FindingsSort | null, key: SortKey): FindingsSort | null {
  if (current?.key !== key) {
    return { desc: false, key }
  }
  return current.desc ? null : { desc: true, key }
}

const ascending: Readonly<
  Record<(typeof sortKeys.groups)[number], (left: FindingGroup, right: FindingGroup) => number>
> = {
  advisories: (left, right) => left.findings.length - right.findings.length,
  fix: (left, right) =>
    remediationRank[left.remediation] - remediationRank[right.remediation] ||
    compareVersions(left.fix.upgrade ?? '', right.fix.upgrade ?? '', left.ecosystem),
  package: (left, right) =>
    text.compare(left.name, right.name) ||
    compareVersions(left.version, right.version, left.ecosystem),
  repository: (left, right) =>
    text.compare(repositoryLabel(left.repository), repositoryLabel(right.repository)),
  severity: (left, right) =>
    severityRank[right.severity] - severityRank[left.severity] ||
    left.findings.length - right.findings.length,
  where: (left, right) => tierRank[right.tier] - tierRank[left.tier],
}

/** Ties keep the default exposure-first order. */
function sortGroups(groups: readonly FindingGroup[], sort: FindingsSort | null): FindingGroup[] {
  if (sort === null || sort.key === 'advisory') {
    return [...groups]
  }
  const compare = ascending[sort.key]
  return groups.toSorted((left, right) => (sort.desc ? compare(right, left) : compare(left, right)))
}

export { nextSort, sortGroups, sortIn, sortKeys, sortNames }
export type { FindingsSort, FindingsView, SortKey }
