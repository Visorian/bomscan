/*
 * The build an image artifact covered, as the artifact names it, and where it stands against the
 * repository's default branch: when its commit was made, how many commits came after it, and a
 * newer successful build no artifact covers yet.
 */
import { array, fields, number, string } from '../shared/json.ts'
import type { GitHub } from './github.ts'

/** An artifact's build: its commit and the run that built it. */
interface ScanBuild {
  readonly sha: string
  /** The run's page on GitHub, null when the artifact names none of the repository's own runs. */
  readonly runUrl: string | null
  /** The run's ID, null for an artifact that names only its URL. */
  readonly runId: number | null
}

/** Where a scanned build stands on its branch; what GitHub can't answer stays null. */
interface ScannedBuild {
  readonly branch: string
  readonly sha: string
  readonly runUrl: string | null
  /** When the build's commit was made, in milliseconds. */
  readonly committedAt: number | null
  /** Commits the branch gained since the build. */
  readonly behind: number | null
  /**
   * The newest successful run of the build's workflow on the branch, when it came later; `none`
   * when no run came later, null when GitHub's newest runs don't tell.
   */
  readonly newer:
    | {
        readonly sha: string
        readonly runUrl: string
        readonly builtAt: number | null
      }
    | 'none'
    | null
}

const SHA = /^[0-9a-f]{40}$/u
const RUN_URL = /^https:\/\/github\.com\/(?<repository>[^/]+\/[^/]+)\/actions\/runs\/(?<id>\d+)$/u

/**
 * The run URL an artifact names, when it is a run of `repository` on GitHub, and the run it names
 * if the artifact names one; anything else, which the artifact's author controls, is dropped.
 */
function runUrlOf(value: unknown, repository: string, runId: number | null): string | null {
  const run = typeof value === 'string' ? RUN_URL.exec(value)?.groups : undefined
  return typeof value === 'string' &&
    run?.['repository']?.toLowerCase() === repository.toLowerCase() &&
    (runId === null || Number(run['id']) === runId)
    ? value
    : null
}

/**
 * The build an artifact of `repository` names, or null for one that names none or names it in
 * another shape.
 */
function buildOf(value: unknown, repository: string): ScanBuild | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return null
  }
  const build = fields(value)
  const sha = build.get('sha')
  const id = build.get('runId')
  const runId = typeof id === 'number' && Number.isSafeInteger(id) ? id : null
  return typeof sha === 'string' && SHA.test(sha)
    ? { runId, runUrl: runUrlOf(build.get('runUrl'), repository, runId), sha }
    : null
}

function time(value: unknown): number | null {
  const result = typeof value === 'string' ? Date.parse(value) : Number.NaN
  return Number.isFinite(result) ? result : null
}

// The newest successful runs read to find a later one of the repository's own branch.
const RUNS_PAGE = 20

/** The ID of a listed run's repository object, undefined for one GitHub left out. */
function repositoryId(value: unknown): unknown {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? fields(value).get('id')
    : undefined
}

/** Whether a listed run ran on `branch` of the repository itself. */
function onOwnBranch(run: ReadonlyMap<string, unknown>, branch: string): boolean {
  const id = repositoryId(run.get('repository'))
  // A fork's pull request runs in the repository too, with the fork's branch name as head_branch.
  return (
    run.get('head_branch') === branch &&
    typeof id === 'number' &&
    repositoryId(run.get('head_repository')) === id
  )
}

/**
 * The newest successful run of the scanned build's workflow on the repository's own branch when it
 * came later, `none` when none did, and null when the newest runs don't reach back to the build.
 */
async function newerBuild(
  github: GitHub,
  repository: string,
  branch: string,
  runId: number | null,
): Promise<ScannedBuild['newer']> {
  if (runId === null) {
    return null
  }
  try {
    const run = fields((await github.get(`/repos/${repository}/actions/runs/${runId}`)).data)
    const scanned = time(run.get('created_at'))
    const listed = fields(
      (
        await github.get(
          `/repos/${repository}/actions/workflows/${number(run.get('workflow_id'))}/runs?branch=${encodeURIComponent(branch)}&status=success&per_page=${RUNS_PAGE}`,
        )
      ).data,
    )
    const runs = array(listed.get('workflow_runs')).map((entry) => fields(entry))
    // GitHub lists the newest runs first: every run above the scanned one came later.
    for (const entry of runs) {
      const created = time(entry.get('created_at'))
      if (scanned === null || created === null) {
        return null
      }
      if (number(entry.get('id')) === runId || created < scanned) {
        return 'none'
      }
      if (onOwnBranch(entry, branch)) {
        return {
          builtAt: time(entry.get('updated_at')),
          runUrl: string(entry.get('html_url')),
          sha: string(entry.get('head_sha')),
        }
      }
    }
    return runs.length >= number(listed.get('total_count')) ? 'none' : null
  } catch {
    return null
  }
}

/** Where the scanned build stands on `branch`, or null for an artifact that names no build. */
async function buildPosition(
  github: GitHub,
  repository: string,
  branch: string,
  build: ScanBuild | null,
): Promise<ScannedBuild | null> {
  if (build === null) {
    return null
  }
  const unknown = {
    behind: null,
    branch,
    committedAt: null,
    newer: await newerBuild(github, repository, branch, build.runId),
    runUrl: build.runUrl,
    sha: build.sha,
  }
  try {
    const response = await github.get(
      `/repos/${repository}/compare/${build.sha}...${encodeURIComponent(branch)}?per_page=1`,
    )
    const compared = fields(response.data)
    const commit = fields(fields(compared.get('base_commit')).get('commit'))
    return {
      ...unknown,
      behind: number(compared.get('ahead_by')),
      committedAt: time(fields(commit.get('committer')).get('date')),
    }
  } catch {
    return unknown
  }
}

export { buildOf, buildPosition, runUrlOf, time }
export type { ScanBuild, ScannedBuild }
