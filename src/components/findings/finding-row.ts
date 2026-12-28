import type { Severity } from '../../../packages/matching/src/osv-findings.ts'
import type { FeedFinding, FeedRepository } from '../../../shared/findings-model.ts'
import { importTargetName } from '../../../shared/import-keys.ts'
import type { RemediationState } from '../../../shared/remediation-model.ts'
import { buildName, savedBuild, scanLabel } from '../../utils/build-scans.ts'
import { exposure, releasedFix } from '../../utils/findings-order.ts'
import type { Exposure, ReleasedFix } from '../../utils/findings-order.ts'

/** A finding as the table shows it, with what the page derives from its repository. */
interface FindingRow {
  readonly key: string
  readonly finding: FeedFinding
  readonly repository: FeedRepository | undefined
  readonly exposure: Exposure
  readonly fixedIn: ReleasedFix
}

const severityLabels: Readonly<Record<Severity, string>> = {
  critical: 'Critical',
  high: 'High',
  low: 'Low',
  medium: 'Medium',
  unknown: 'Unrated',
}

function findingRows(
  findings: readonly FeedFinding[],
  repositories: readonly FeedRepository[],
): FindingRow[] {
  const byName = new Map(repositories.map((entry) => [entry.repository, entry]))
  return findings.map((finding) => {
    const repository = byName.get(finding.repository)
    return {
      exposure: exposure(finding, repository),
      finding,
      fixedIn: releasedFix(finding),
      key: finding.key,
      repository,
    }
  })
}

/** The name behind a storage key, without its origin or options. */
function repositoryDisplayName(repository: string): string {
  const build = savedBuild(repository)
  return build ? buildName(build.request, build.workspace) : importTargetName(repository)
}

/** Label distinguishing an import or a browser build from a GitHub repository of the same name. */
function repositoryLabel(repository: string): string {
  return scanLabel(repository)
}

/** The branch the repository's build is compared with, by name when known. */
function branchName(repository: FeedRepository | undefined): string {
  return repository?.position?.branch ?? 'the default branch'
}

/** A short label for whether the default branch dropped an image finding since its build. */
function branchLabel(row: FindingRow): string {
  if (row.repository?.contract === 'imported') {
    return 'Imported snapshot'
  }
  const { branch } = row.finding
  if (branch === null) {
    return 'In the branch lockfile'
  }
  if (branch.state === 'fixed') {
    return `Dropped on ${branchName(row.repository)}`
  }
  return branch.state === 'installed' ? `Still on ${branchName(row.repository)}` : 'Unknown'
}

const SHORT_SHA = 7

/** What each remediation state says in the table and the dialog. */
const remediationLabels: Readonly<Record<RemediationState, string>> = {
  blocked: 'Blocked by a range',
  bundled: 'Bundled in the image',
  'fix-published': 'Fix published',
  fixable: 'Fixable',
  'fixed-on-branch': 'Dropped on the branch',
  image: 'OS or base image package',
  'no-fix': 'No fix published',
  'security-branch': 'On security-fixes/bun',
  unknown: 'Unknown',
}

/** The table's order of remediation states: what a person can act on first. */
const remediationRank: Readonly<Record<RemediationState, number>> = {
  blocked: 3,
  bundled: 5,
  'fix-published': 2,
  fixable: 1,
  'fixed-on-branch': 6,
  image: 4,
  'no-fix': 8,
  'security-branch': 0,
  unknown: 7,
}

/** The version the primary step moves to, if it names one. */
function remediationTarget(row: FindingRow): string | null {
  const { remediation } = row.finding
  return remediation.steps.find((step) => step.state === remediation.state)?.target ?? null
}

const BREAK_SEGMENTS = /[^/\-_.:]+[/\-_.:]*|[/\-_.:]+/gu

/**
 * Splits an identifier after natural separators (`/`, `-`, `_`, `.`, `:`) so `<wbr>` elements
 * let the browser prefer separator breaks before falling back to mid-segment wrapping.
 */
function wrapSegments(value: string): string[] {
  return value.match(BREAK_SEGMENTS) ?? []
}

export {
  branchLabel,
  branchName,
  findingRows,
  remediationLabels,
  remediationRank,
  remediationTarget,
  repositoryDisplayName,
  repositoryLabel,
  severityLabels,
  SHORT_SHA,
  wrapSegments,
}
export type { FindingRow }
