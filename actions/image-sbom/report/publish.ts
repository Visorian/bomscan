/*
 * Publication of a complete report: only from a trusted run on the repository's default branch at
 * its current head, which is the build commit, and only the exact SARIF the selection produced.
 * A rejected or failed upload throws, so it can't pass for a publication.
 */
import type { Reason } from './contract.ts'
import type { Publisher } from './github.ts'

/** Events whose runs execute the default branch's own workflow at its own commit. */
const TRUSTED_EVENTS = new Set(['push', 'schedule', 'workflow_dispatch'])

interface RunContext {
  readonly eventName: string
  readonly runId: string
  /** GITHUB_REF and GITHUB_SHA of the run. */
  readonly ref: string
  readonly sha: string
  readonly buildSha: string
}

/** An upload GitHub refused or failed to process. */
class UploadRejected extends Error {
  public constructor(message: string) {
    super(message)
    this.name = 'UploadRejected'
  }
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : 'an unknown error'
}

/**
 * Why this run may not publish, checked in order: the event, the commit, the branch, then the
 * branch's head, so a run of an older commit never replaces a newer report. The ref to upload to
 * when nothing stands in the way.
 */
async function trust(
  run: RunContext,
  publisher: Publisher,
): Promise<{ readonly reasons: readonly Reason[]; readonly ref: string | null }> {
  if (!TRUSTED_EVENTS.has(run.eventName)) {
    return {
      reasons: [
        {
          code: 'untrusted-event',
          message:
            'Only push, schedule and workflow_dispatch runs publish; pull requests and other events only preview.',
        },
      ],
      ref: null,
    }
  }
  if (run.sha !== run.buildSha) {
    return {
      reasons: [
        {
          code: 'build-not-current',
          message: 'The build commit is not the commit this run is for.',
        },
      ],
      ref: null,
    }
  }
  let branch: string
  let head: string
  try {
    const repo = await publisher.repository()
    if (repo.fork) {
      return { reasons: [{ code: 'fork', message: 'Forks can preview reports only.' }], ref: null }
    }
    branch = repo.defaultBranch
    if (run.ref !== `refs/heads/${branch}`) {
      return {
        reasons: [{ code: 'not-default-branch', message: 'The run is not on the default branch.' }],
        ref: null,
      }
    }
    if (run.runId !== (await publisher.latestRun(branch, run.buildSha))) {
      return {
        reasons: [
          { code: 'superseded-run', message: 'A newer workflow run exists for this commit.' },
        ],
        ref: null,
      }
    }
    head = await publisher.branchHead(branch)
  } catch (error) {
    return {
      reasons: [
        {
          code: 'upload-unavailable',
          message: `Could not verify the latest run and branch head. ${describe(error)} The job needs actions: read and contents: read.`,
        },
      ],
      ref: null,
    }
  }
  if (head !== run.buildSha) {
    return {
      reasons: [
        {
          code: 'build-not-current',
          message:
            'The default branch has moved past the build commit, so a newer run reports instead.',
        },
      ],
      ref: null,
    }
  }
  return { reasons: [], ref: `refs/heads/${branch}` }
}

interface Polling {
  readonly attempts: number
  readonly intervalMs: number
}

/**
 * Uploads the SARIF and waits a bounded time for GitHub to process it: `published` once GitHub
 * reports it complete, `processing` when it is still pending at the end.
 */
async function publish(
  sarif: string,
  ref: string,
  buildSha: string,
  publisher: Publisher,
  polling: Polling,
): Promise<{ readonly disposition: 'published' | 'processing'; readonly id: string }> {
  let id: string
  try {
    id = await publisher.uploadSarif({ commitSha: buildSha, ref, sarif })
  } catch (error) {
    throw new UploadRejected(
      `GitHub did not accept the upload: ${describe(error)} The job needs security-events: write, and code scanning must be available for the repository.`,
    )
  }
  return await processed(id, publisher, polling, 0)
}

/** Waits for GitHub to process upload `id`, one status read per interval. */
async function processed(
  id: string,
  publisher: Publisher,
  polling: Polling,
  attempt: number,
): Promise<{ readonly disposition: 'published' | 'processing'; readonly id: string }> {
  if (attempt === polling.attempts) {
    return { disposition: 'processing', id }
  }
  await new Promise((resolve) => {
    setTimeout(resolve, polling.intervalMs)
  })
  // A status read that fails is retried at the next interval.
  const state = await publisher.sarifStatus(id).catch(() => null)
  if (state?.status === 'complete') {
    return { disposition: 'published', id }
  }
  if (state?.status === 'failed') {
    throw new UploadRejected(
      `GitHub failed to process the upload: ${state.errors.slice(0, 5).join('; ') || 'no error given'}.`,
    )
  }
  return await processed(id, publisher, polling, attempt + 1)
}

export { publish, trust, TRUSTED_EVENTS, UploadRejected }
export type { Polling, RunContext }
