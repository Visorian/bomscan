/*
 * The shared `bun-security-fixes.yml` workflow runs `bun audit fix` on the default branch
 * and keeps the result on `security-fixes/bun`. bomscan reads that branch's bun.lock with
 * Contents read access to show fixes that are already waiting in a pull request.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { fields, string } from '../shared/json.ts'
import { GitHubError } from './github-error.ts'
import { downloadBlob, lockfilePackages, treeFiles } from './lockfile-collector.ts'
import type { Collector } from './lockfile-collector.ts'
import { workflowTexts } from './lockfile-store.ts'
import { saveSecurityBranches, storedSecurityBranches } from './remediation-store.ts'
import type { SecurityBranch } from './remediation-store.ts'

const SECURITY_BRANCH = 'security-fixes/bun'
const NOT_FOUND = 404
const USES =
  /^(?<indent>\s*)uses:\s*["']?[\w.-]+\/[\w.-]+\/\.github\/workflows\/bun-security-fixes\.ya?ml@/u
const WORKING_DIRECTORY = /^\s*working-directory:\s*["']?(?<path>[^"'#\s]+)/u
const INDENT = /^\s*/u

function indentOf(line: string): number {
  return INDENT.exec(line)?.[0].length ?? 0
}

/**
 * The bun.lock paths the shared workflow's calls cover: `working-directory` of each call, `.` by
 * default. A directory given as an expression can't be resolved and is left out.
 */
function securityFixLockfiles(workflows: readonly string[]): string[] {
  const paths = new Set<string>()
  for (const workflow of workflows) {
    const lines = workflow.split('\n')
    for (const [index, line] of lines.entries()) {
      const call = USES.exec(line)
      if (call === null) {
        continue
      }
      // A reusable workflow is called by a job; its `with:` sits beside the job's `uses:` key.
      const indent = (call.groups?.['indent'] ?? '').length
      const end = lines.findIndex(
        (next, at) => at > index && next.trim() !== '' && indentOf(next) < indent,
      )
      const block = lines.slice(index + 1, end === -1 ? undefined : end)
      const directory =
        block.map((entry) => WORKING_DIRECTORY.exec(entry)?.groups?.['path']).find(Boolean) ?? '.'
      if (!directory.includes('${{')) {
        paths.add(posix.normalize(posix.join(directory, 'bun.lock')))
      }
    }
  }
  return [...paths].toSorted()
}

/** Whether a repository's stored workflows call the shared workflow, and for which lockfiles. */
async function calledFor(database: Database, repository: string): Promise<string[]> {
  return securityFixLockfiles(await workflowTexts(database, repository))
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

type Stored = SecurityBranch & { readonly blobSha: string | null }

/** What a refresh read of one security fix branch. */
interface SecurityBranchReport {
  readonly path: string
  /** The branch head; null when the branch doesn't exist or couldn't be read. */
  readonly commit: string | null
  readonly packages: number | null
  readonly problem: string | null
}

/** The branch's bun.lock at `path`: kept when its blob didn't change, read and parsed otherwise. */
async function branchLockfile(
  collector: Collector,
  repository: string,
  head: { readonly commit: string; readonly tree: string },
  paths: readonly string[],
  previous: ReadonlyMap<string, Stored>,
): Promise<Stored[]> {
  const checkedAt = Date.now()
  const { files } = await treeFiles(collector.github, repository, head.tree)
  return await paths.reduce<Promise<Stored[]>>(async (done, path) => {
    const base = { branch: SECURITY_BRANCH, checkedAt, commit: head.commit, path }
    const entry = files.find((file) => file.path === path)
    const before = previous.get(path)
    let next: Stored
    if (entry === undefined) {
      next = {
        ...base,
        blobSha: null,
        packages: null,
        problem: `${SECURITY_BRANCH} has no ${path}.`,
      }
    } else if (before?.blobSha === entry.sha && before.packages !== null) {
      next = { ...base, blobSha: entry.sha, packages: before.packages, problem: null }
    } else {
      try {
        const content = await downloadBlob(collector.github, repository, entry)
        const packages = await lockfilePackages(collector.scanner, path, content, collector.signal)
        next = {
          ...base,
          blobSha: entry.sha,
          packages: packages.map((found) => [found.ecosystem, found.name, found.version] as const),
          problem: null,
        }
      } catch (error) {
        next = { ...base, blobSha: null, packages: null, problem: message(error) }
      }
    }
    return [...(await done), next]
  }, Promise.resolve([]))
}

/**
 * Reads the `security-fixes/bun` branch of a repository whose workflows call the shared workflow.
 * A branch that didn't move costs one request; one that doesn't exist is stored as absent.
 */
async function refreshSecurityBranch(
  collector: Collector,
  repository: string,
): Promise<SecurityBranchReport[]> {
  const { database, github } = collector
  const paths = await calledFor(database, repository)
  const previous = await storedSecurityBranches(database, repository)
  let branches: Stored[] = []
  if (paths.length > 0) {
    const checkedAt = Date.now()
    try {
      const data = fields(
        (await github.get(`/repos/${repository}/branches/${encodeURIComponent(SECURITY_BRANCH)}`))
          .data,
      )
      const commit = fields(data.get('commit'))
      const head = {
        commit: string(commit.get('sha')),
        tree: string(fields(fields(commit.get('commit')).get('tree')).get('sha')),
      }
      const unchanged = paths.every((path) => {
        const before = previous.get(path)
        return before?.commit === head.commit && before.problem === null
      })
      branches = unchanged
        ? paths.flatMap((path) => {
            const before = previous.get(path)
            return before === undefined ? [] : [{ ...before, checkedAt }]
          })
        : await branchLockfile(collector, repository, head, paths, previous)
    } catch (error) {
      const absent = error instanceof GitHubError && error.status === NOT_FOUND
      branches = paths.map((path) => ({
        blobSha: null,
        branch: SECURITY_BRANCH,
        checkedAt,
        commit: null,
        packages: null,
        path,
        problem: absent ? null : message(error),
      }))
    }
  }
  await saveSecurityBranches(database, repository, branches)
  return branches.map((entry) => ({
    commit: entry.commit,
    packages: entry.packages?.length ?? null,
    path: entry.path,
    problem: entry.problem,
  }))
}

export { calledFor, refreshSecurityBranch, SECURITY_BRANCH, securityFixLockfiles }
export type { SecurityBranchReport }
