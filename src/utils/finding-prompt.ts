import type { Severity } from '../../packages/matching/src/osv-findings.ts'
/*
 * The investigation prompt describes the filters, then lists each package version, where it
 * occurs, its advisories, what fixes it and what the default branch already changed.
 */
import type { FeedFinding, FeedRepository } from '../../shared/findings-model.ts'
import { groupFix, groupKey } from './finding-groups.ts'
import type { GroupFix } from './finding-groups.ts'
import { dependencyLabel, fixLabels, scopeLabels } from './findings-filters.ts'
import type { Picks } from './findings-filters.ts'
import { imageEvidence, plural, severities, severityRank } from './findings-order.ts'
import { pseudoCommit } from './releases.ts'

const findingsPrompt = `Investigate whether and how these vulnerabilities can be fixed: {scope}.
For each package version below, find how the repository gets it (the dependency chain in its lockfile, the base image tag, the distribution repository or the module release), check whether the fixed version is available there, and propose the smallest change that ships it, or say why none can yet. Report before changing anything.

{findings}`

const ratings: Readonly<Record<Severity, string>> = {
  critical: 'critical',
  high: 'high',
  low: 'low',
  medium: 'medium',
  unknown: 'unrated',
}

/**
 * What the picks and the search select, such as "the 3 high advisories with runtime scope in
 * example/app".
 */
function promptScope(
  count: number,
  picks: Picks,
  repositories: readonly FeedRepository[],
  search = '',
): string {
  const rated = picks.severity === null ? '' : `${ratings[picks.severity]} `
  const filtered = search !== '' || Object.values(picks).some((value) => value !== null)
  const service = repositories.find(
    (entry) => picks.service?.startsWith(`${entry.repository} `) === true,
  )
  const path = service && picks.service?.slice(service.repository.length + 1)
  let source = ''
  if (service && path !== undefined) {
    source = imageEvidence(service, path)
      ? ` that ship in the ${path} image of ${service.repository}`
      : ` resolved in ${path} of ${service.repository}`
  }
  return [
    `${filtered ? 'the' : 'all'} ${plural(count, `${rated}advisory`, `${rated}advisories`)}`,
    picks.category === null ? '' : ` (${picks.category.toLowerCase()})`,
    picks.ecosystem === null ? '' : ` in ${picks.ecosystem} packages`,
    picks.scope === null ? '' : ` (${scopeLabels[picks.scope].toLowerCase()})`,
    picks.fix === null ? '' : ` (${fixLabels[picks.fix].toLowerCase()})`,
    source,
    picks.repository === null || service !== undefined ? '' : ` in ${picks.repository}`,
    search === '' ? '' : ` that match "${search}"`,
  ].join('')
}

function where(finding: FeedFinding, repository: FeedRepository | undefined): string {
  const images = finding.locations.filter((place) => place.kind === 'image')
  const shipped = images.filter((place) => imageEvidence(repository, place.path))
  const resolved = images.filter((place) => !imageEvidence(repository, place.path))
  const lockfiles = finding.locations.filter((place) => place.kind === 'lockfile')
  return [
    shipped.length === 0 ? '' : `ships in ${shipped.map((place) => place.path).join(', ')}`,
    resolved.length === 0
      ? ''
      : `resolved in ${resolved.map((place) => place.path).join(', ')} (image presence unconfirmed)`,
    ...lockfiles.map((place) => `${dependencyLabel(place)} in ${place.path}`),
  ]
    .filter((part) => part !== '')
    .join('; ')
}

function branchNote(group: readonly FeedFinding[], branch: string): string {
  const states = group.map((finding) => finding.branch)
  const [first] = states
  if (first?.state === 'fixed' && states.every((state) => state?.state === 'fixed')) {
    const now = first.versions.length === 0 ? 'no version of it' : first.versions.join(', ')
    return ` ${branch} already dropped it since the scanned build (now ${now}); the next build ships that.`
  }
  return ''
}

/** An unreleased fix for the prompt, with the full version an agent can resolve. */
function unreleasedFix(version: string): string {
  const commit = pseudoCommit(version)
  return commit === null ? `pre-release ${version}` : `commit ${commit} (pseudo-version ${version})`
}

/**
 * What fixes a package version: the highest released fix and how many advisories it fixes, then
 * those fixed only in a pre-release or commit, those whose fix order is unknown, and the rest.
 */
function fixSentence(fix: GroupFix, version: string): string {
  const { fixes, total, unknown, unreleased, upgrade } = fix
  if (upgrade !== null && fixes === total) {
    return `${upgrade} fixes all.`
  }
  const none = total - fixes - unknown - unreleased.length
  const parts = [
    upgrade === null ? '' : `${upgrade}, the highest released fix, fixes ${fixes} of ${total}`,
    ...unreleased.map(
      (entry) => `${entry.advisory} has no released fix, only ${unreleasedFix(entry.version)}`,
    ),
    unknown === 0
      ? ''
      : `for ${unknown} of ${total}, whether OSV's fixed versions come after ${version} is unknown: bomscan can't order these versions`,
    none === 0
      ? ''
      : `${plural(none, 'advisory', 'advisories')} ${none === 1 ? 'has' : 'have'} no fixed version`,
  ].filter((part) => part !== '')
  const sentence = parts.join('; ')
  return `${sentence.charAt(0).toUpperCase()}${sentence.slice(1)}.`
}

/** One line per package version: where it occurs, how bad, what fixes it and which advisories. */
function promptFindings(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
): string {
  const groups = new Map<string, FeedFinding[]>()
  for (const finding of findings) {
    const key = groupKey(finding)
    groups.set(key, [...(groups.get(key) ?? []), finding])
  }
  const byName = new Map(repositories.map((entry) => [entry.repository, entry]))
  return [...groups.values()]
    .map((group) => {
      const ordered = group.toSorted(
        (left, right) => severityRank[left.severity] - severityRank[right.severity],
      )
      const [sample] = ordered
      if (sample === undefined) {
        return ''
      }
      const counts = severities
        .map(
          (level) => [level, group.filter((finding) => finding.severity === level).length] as const,
        )
        .filter(([, count]) => count > 0)
        .map(([level, count]) => `${count} ${ratings[level]}`)
        .join(', ')
      const fix = fixSentence(groupFix(group), sample.version)
      const ignored = group
        .filter((finding) => finding.ignored !== null)
        .map((finding) => finding.advisory)
      const names = ordered
        .flatMap((finding) => (finding.cves.length > 0 ? finding.cves : [finding.advisory]))
        .join(', ')
      return [
        `- ${sample.repository}: ${sample.name} ${sample.version} (${sample.ecosystem}; ${where(sample, byName.get(sample.repository))}): ${counts}. ${fix}`,
        branchNote(group, byName.get(sample.repository)?.position?.branch ?? 'the default branch'),
        ignored.length === 0 ? '' : ` CI ignores ${ignored.join(', ')}.`,
        ` ${names}`,
      ].join('')
    })
    .join('\n')
}

/** The prompt for a selection: every known placeholder is filled, anything else stays as written. */
function fillPrompt(template: string, context: Readonly<Record<string, string>>): string {
  return template.replaceAll(/\{(?<name>\w+)\}/gu, (match, name: string) => context[name] ?? match)
}

/** The investigation prompt for the findings a filter selects. */
function investigationPrompt(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
  picks: Picks,
  search = '',
): string {
  return fillPrompt(findingsPrompt, {
    findings: promptFindings(findings, repositories),
    scope: promptScope(findings.length, picks, repositories, search),
  })
}

/** The investigation prompt for one finding, opened from the table. */
function findingPrompt(finding: FeedFinding, repositories: readonly FeedRepository[]): string {
  return fillPrompt(findingsPrompt, {
    findings: promptFindings([finding], repositories),
    scope: `the ${ratings[finding.severity]} advisory ${finding.advisory} in ${finding.name} ${finding.version} of ${finding.repository}`,
  })
}

export { fillPrompt, findingPrompt, findingsPrompt, investigationPrompt, promptFindings }
