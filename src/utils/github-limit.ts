import type { FeedRepository } from '../../shared/findings-model.ts'

const limit = /GitHub (?:403|429) rate limit/u
const reset = /resets at (\d{4}-\d\d-\d\dT[\d:.]+Z)/u
const time = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  day: 'numeric',
  month: 'short',
  hour: 'numeric',
  minute: '2-digit',
  second: '2-digit',
  timeZoneName: 'short',
})

export function isRateLimit(problem: string | null): boolean {
  return problem !== null && limit.test(problem)
}

/** Stored problems contain GitHub's UTC reset instant, not the time the request failed. */
export function localProblem(problem: string): string {
  return problem.replace(reset, (match, iso: string) => {
    const at = Date.parse(iso)
    return Number.isFinite(at) ? `quota reset ${time.format(at)}` : match
  })
}

export function retryTime(problems: readonly string[]): string | null {
  const resets = problems
    .map((problem) => Date.parse(reset.exec(problem)?.[1] ?? ''))
    .filter((value) => Number.isFinite(value))
  const latest = Math.max(...resets)
  return latest > Date.now() ? time.format(latest) : null
}

function lockfileProblems(entry: Pick<FeedRepository, 'lockfiles'>): (string | null)[] {
  const locks = entry.lockfiles
  return [locks.problem, locks.treeProblem, ...locks.lockfiles.map((lock) => lock.problem)]
}

/** Separate the latest attempt from saved failures, including after a browser restart. */
export function repositoryLimits(
  repositories: readonly Pick<FeedRepository, 'repository' | 'imageError' | 'lockfiles'>[],
  checked: ReadonlySet<string>,
): {
  current: ReadonlyMap<string, readonly string[]>
  previous: ReadonlyMap<string, readonly string[]>
} {
  const current = new Map<string, string[]>()
  const previous = new Map<string, string[]>()
  for (const entry of repositories) {
    const failures = [entry.imageError, ...lockfileProblems(entry)].filter(
      (problem): problem is string => isRateLimit(problem),
    )
    if (failures.length > 0) {
      const group = checked.has(entry.repository) ? current : previous
      group.set(entry.repository, [...new Set(failures)])
    }
  }
  return { current, previous }
}

// Retain the detailed coverage warning for any unrelated unreadable or unsupported lockfiles.
export function onlyRateLimited(entry: FeedRepository): boolean {
  const problems = lockfileProblems(entry).filter((problem) => problem !== null)
  return problems.length > 0 && problems.every((problem) => isRateLimit(problem))
}
