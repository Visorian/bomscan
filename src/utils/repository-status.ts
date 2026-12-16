import type { LockfileCoverage } from '../../server/lockfile-coverage.ts'
import type { FeedRepository } from '../../shared/findings-model.ts'
import { isRateLimit } from './github-limit.ts'

const missingRepository = /^GitHub 404 reading \/repos\/[^/]+\/[^/]+$/u

/** Older browser snapshots and server reports only carry the original GitHub message. */
export function lockfileIssue(coverage: LockfileCoverage): string | null {
  const { problem, failure, lockfiles } = coverage
  if (problem === null) {
    return lockfiles.length > 0 && lockfiles.every((file) => file.state === 'unsupported')
      ? 'No supported lockfiles'
      : null
  }
  if (isRateLimit(problem)) {
    return 'GitHub rate limit reached'
  }
  if (
    failure === 'not-found' ||
    missingRepository.test(problem) ||
    problem === 'Check the repository name and make sure the repository is public.'
  ) {
    return 'Repository not found or inaccessible'
  }
  if (failure === 'empty') {
    return 'Empty repository'
  }
  if (failure === 'unsupported' || problem.startsWith('No supported lockfiles')) {
    return 'No supported lockfiles in Direct mode'
  }
  if (failure === 'limit') {
    return 'Repository exceeds scan limits'
  }
  if (failure === 'access') {
    return 'GitHub access denied'
  }
  return 'Lockfile check failed'
}

export function repositoryIssue(entry: FeedRepository): string | null {
  const issue = lockfileIssue(entry.lockfiles)
  if (issue !== null) {
    return entry.matchedAt !== null && entry.lockfiles.collected
      ? `${issue} · Previous results`
      : issue
  }
  if (entry.matchError !== null && entry.matchedAt === null) {
    return 'Vulnerability check failed'
  }
  return null
}
