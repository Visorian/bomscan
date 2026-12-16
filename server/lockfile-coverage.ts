/*
 * How much of a repository's declared inventory bomscan read: the outcome of the last collection
 * of its default branch, kept across restarts, whether the tree listing was complete, and each
 * lockfile that is unsupported or couldn't be read. What wasn't read is unknown, not empty.
 */
import type { Database } from '@tursodatabase/database'

import { fields, number, string } from '../shared/json.ts'
import type { RepositoryFailure } from '../shared/repository-problem.ts'
import { lockfileSupport } from './lockfile-formats.ts'
import { repositorySnapshots, repositoryState } from './lockfile-store.ts'

/** One lockfile path of the default branch, and whether its current content was read. */
interface CoveredLockfile {
  readonly path: string
  /** `read` when its current content is stored; else unsupported or unreadable, with the reason. */
  readonly state: 'read' | 'unsupported' | 'unreadable'
  readonly problem: string | null
  /** Whether an earlier content of the path is kept and used in its place. */
  readonly kept: boolean
}

interface LockfileCoverage {
  /** When the last collection finished; null before the first. */
  readonly checkedAt: number | null
  readonly failure?: RepositoryFailure | null
  /** Why the last collection failed as a whole, such as an unreadable branch or no scanner. */
  readonly problem: string | null
  /** Why the branch's file listing was incomplete, such as GitHub truncating the tree. */
  readonly treeProblem: string | null
  /** Optional workspace metadata affects peer labels without changing package coverage. */
  readonly peerProblem?: string
  readonly lockfiles: readonly CoveredLockfile[]
  /** Whether a collection ever read the branch, so the lockfiles above are what it found. */
  readonly collected: boolean
  /** Whether every lockfile of the branch was read in the last collection. */
  readonly complete: boolean
}

/** Records the outcome of a repository's lockfile collection: null when it succeeded. */
async function saveLockfileRead(
  database: Database,
  repository: string,
  error: string | null,
): Promise<void> {
  await database.run(
    'INSERT OR REPLACE INTO lockfile_reads VALUES (?, ?, ?)',
    repository,
    Date.now(),
    error,
  )
}

async function lockfileCoverage(database: Database, repository: string): Promise<LockfileCoverage> {
  const row: unknown = await database.get(
    'SELECT checked_at, error FROM lockfile_reads WHERE repository = ?',
    repository,
  )
  const read = row === undefined ? null : fields(row)
  const error = read?.get('error') ?? null
  const problem = error === null ? null : string(error)
  const branch = await repositoryState(database, repository)
  const treeProblem = branch?.treeProblem ?? null
  const lockfiles = [...(await repositorySnapshots(database, repository)).values()].map(
    (snapshot): CoveredLockfile => {
      let state: CoveredLockfile['state'] = 'read'
      if (snapshot.problem !== null) {
        state = lockfileSupport(snapshot.path) === 'unsupported' ? 'unsupported' : 'unreadable'
      }
      return {
        kept: snapshot.problem !== null && snapshot.blobSha !== null,
        path: snapshot.path,
        problem: snapshot.problem,
        state,
      }
    },
  )
  return {
    checkedAt: read === null ? null : number(read.get('checked_at')),
    collected: branch !== null,
    complete:
      branch !== null &&
      problem === null &&
      treeProblem === null &&
      lockfiles.every((lockfile) => lockfile.state === 'read'),
    lockfiles,
    problem,
    treeProblem,
  }
}

export { lockfileCoverage, saveLockfileRead }
export type { CoveredLockfile, LockfileCoverage }
