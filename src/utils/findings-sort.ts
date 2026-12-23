/*
 * The Findings list's sort, shared by both views: the package versions and the advisory table.
 * Without one, both keep the exposure-first order. A key the current view lacks falls back to it,
 * so switching views never shows a sort that isn't applied.
 */
import { compareVersions } from '../../packages/matching/src/fixed-versions.ts'
import { remediationRank } from '../components/findings/finding-row.ts'
import type { FindingGroup } from './finding-groups.ts'
import { severityRank, tierRank } from './findings-order.ts'

type FindingsView = 'groups' | 'advisories'
type SortKey = 'severity' | 'advisories' | 'package' | 'repository' | 'where' | 'fix'

/** Ascending reads least severe, fewest, A to Z, most exposed or most actionable first. */
interface FindingsSort {
  readonly key: SortKey
  readonly desc: boolean
}

const sortKeys: Readonly<Record<FindingsView, readonly SortKey[]>> = {
  advisories: ['severity', 'package', 'where', 'fix', 'repository'],
  groups: ['severity', 'advisories', 'package', 'where', 'fix', 'repository'],
}

const sortNames: Readonly<Record<SortKey, string>> = {
  advisories: 'Advisories',
  fix: 'Remediation',
  package: 'Package',
  repository: 'Repository',
  severity: 'Severity',
  where: 'Where',
}

/** What each direction means, by key, so the control never says only "ascending". */
const directionNames: Readonly<Record<SortKey, { readonly asc: string; readonly desc: string }>> = {
  advisories: { asc: 'Fewest first', desc: 'Most first' },
  fix: { asc: 'Most actionable first', desc: 'Least actionable first' },
  package: { asc: 'A to Z', desc: 'Z to A' },
  repository: { asc: 'A to Z', desc: 'Z to A' },
  severity: { asc: 'Least severe first', desc: 'Most severe first' },
  where: { asc: 'Most exposed first', desc: 'Least exposed first' },
}

/** The sort in a phrase for the list's status line, such as "most severe first". */
function sortPhrase(sort: FindingsSort): string {
  const direction = directionNames[sort.key][sort.desc ? 'desc' : 'asc']
  if (sort.key === 'package' || sort.key === 'repository') {
    return `by ${sort.key}, ${direction}`
  }
  const phrase = direction.toLowerCase()
  return sort.key === 'advisories' ? phrase.replace(' first', ' advisories first') : phrase
}

/** The direction a key starts in: most severe and most advisories first, names A to Z. */
const startsDescending: Readonly<Record<SortKey, boolean>> = {
  advisories: true,
  fix: false,
  package: false,
  repository: false,
  severity: true,
  where: false,
}

const text = new Intl.Collator('en')

/** The sort a view applies: null, the page's order, when the view has no such key. */
function sortIn(view: FindingsView, sort: FindingsSort | null): FindingsSort | null {
  return sort !== null && sortKeys[view].includes(sort.key) ? sort : null
}

/** A key's first direction, then the other, then the page's order again. */
function nextSort(current: FindingsSort | null, key: SortKey): FindingsSort | null {
  if (current?.key !== key) {
    return { desc: startsDescending[key], key }
  }
  return current.desc === startsDescending[key] ? { desc: !current.desc, key } : null
}

const ascending: Readonly<Record<SortKey, (left: FindingGroup, right: FindingGroup) => number>> = {
  advisories: (left, right) => left.findings.length - right.findings.length,
  fix: (left, right) => remediationRank[left.remediation] - remediationRank[right.remediation],
  package: (left, right) =>
    text.compare(left.name, right.name) ||
    compareVersions(left.version, right.version, left.ecosystem),
  repository: (left, right) => text.compare(left.repository, right.repository),
  severity: (left, right) =>
    severityRank[right.severity] - severityRank[left.severity] ||
    left.findings.length - right.findings.length,
  where: (left, right) => tierRank[left.tier] - tierRank[right.tier],
}

/** Ties keep the default exposure-first order. */
function sortGroups(groups: readonly FindingGroup[], sort: FindingsSort | null): FindingGroup[] {
  if (sort === null) {
    return [...groups]
  }
  const compare = ascending[sort.key]
  return groups.toSorted((left, right) => (sort.desc ? compare(right, left) : compare(left, right)))
}

export {
  directionNames,
  nextSort,
  sortGroups,
  sortIn,
  sortKeys,
  sortNames,
  sortPhrase,
  startsDescending,
}
export type { FindingsSort, FindingsView, SortKey }
