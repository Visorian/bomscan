/*
 * Reads the declared inventory: every lockfile on each repository's default branch, transitive
 * packages included. GitHub's tree and blob SHAs say what changed, so a branch that didn't move
 * costs two metadata requests, and a lockfile is downloaded and parsed only when its blob is new.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { array, boolean, fields, number, string } from '../shared/json.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import { isWorkflow } from './audit-ignores.ts'
import { workspaceScopes, lockLayout } from './bun-lock.ts'
import type { Scope } from './bun-lock.ts'
import { saveDockerfiles } from './dockerfiles.ts'
import type { GitHubConnection } from './github-connect-data.ts'
import { GitHubError } from './github-error.ts'
import { CONCURRENT_REQUESTS, GitHub } from './github.ts'
import { saveLockfileRead } from './lockfile-coverage.ts'
import { isBunContext, lockfileSupport } from './lockfile-formats.ts'
import {
  blobText,
  builtCommit,
  builtLockfile,
  collectGarbage,
  contentPackages,
  hasBlob,
  hasContent,
  moveToCommit,
  packageCount,
  problemBlob,
  removeSnapshots,
  repositorySnapshots,
  repositoryState,
  saveBlobs,
  saveBuilt,
  saveContent,
  saveContext,
  saveRepositoryState,
  saveSnapshot,
  saveWorkflows,
} from './lockfile-store.ts'
import type { Inventory, LockfilePackage, LockfileSnapshot } from './lockfile-store.ts'
import { OSV_SCANNER, ScanError, scanLockfile } from './osv-scanner.ts'
import type { OsvScanner, ScannedPackage } from './osv-scanner.ts'
import { pnpmScopes, pnpmWorkspaces } from './pnpm-lock.ts'
import { selectedRepositories } from './repository-selection.ts'

// A lockfile or context file larger than this is reported instead of downloaded.
const MAX_FILE_BYTES = 64 * 1024 * 1024
const NOT_FOUND = 404
const UNPROCESSABLE = 422
const utf8 = new TextDecoder('utf-8', { fatal: true })

/** A commit and the tree it points to. */
interface Head {
  readonly commit: string
  readonly tree: string
}

interface TreeEntry {
  readonly path: string
  readonly sha: string
  readonly size: number
}

type LockfileStatus = 'stored' | 'unchanged' | 'unsupported' | 'unreadable'

/** What a refresh did with one lockfile path. */
interface LockfileReport {
  readonly path: string
  readonly status: LockfileStatus
  /** The packages of the snapshot kept for the path, if any. */
  readonly packages: number | null
  readonly problem: string | null
}

interface RepositoryReport {
  readonly repository: string
  readonly branch: string | null
  readonly commit: string | null
  /** `unchanged` when the branch kept its tree, so nothing was read beyond the head. */
  readonly status: 'refreshed' | 'unchanged' | 'failed'
  readonly problem: string | null
  readonly lockfiles: readonly LockfileReport[]
}

/** The lockfiles of a scanned build, or why they are unknown. */
type BuiltReport =
  | { readonly status: 'available'; readonly commit: string; readonly lockfiles: LockfileReport[] }
  | { readonly status: 'unknown'; readonly commit: string; readonly problem: string }

/** A lockfile at a scanned build, for comparison with the branch; unknown is not empty. */
type BuiltLockfile =
  | { readonly status: 'available'; readonly commit: string; readonly packages: LockfilePackage[] }
  | { readonly status: 'absent'; readonly commit: string }
  | { readonly status: 'unknown'; readonly commit: string | null; readonly problem: string }

interface Collector {
  readonly database: Database
  readonly github: GitHub
  readonly scanner: OsvScanner
  readonly step?: (description: string) => void
  /** Stops a running osv-scanner. */
  readonly signal?: AbortSignal | undefined
}

/**
 * Maps each item in turn, waiting for one before starting the next: lockfiles share one database
 * connection, and each scan starts a process.
 */
async function inOrder<T, R>(items: readonly T[], map: (item: T) => Promise<R>): Promise<R[]> {
  return await items.reduce<Promise<R[]>>(
    async (done, item) => [...(await done), await map(item)],
    Promise.resolve([]),
  )
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function encodedPath(repository: string): string {
  return repository
    .split('/')
    .map((part) => encodeURIComponent(part))
    .join('/')
}

/** A repository's default branch and its head. */
async function branchHead(
  github: GitHub,
  repository: string,
): Promise<Head & { readonly branch: string }> {
  const base = `/repos/${encodedPath(repository)}`
  const branch = string(fields((await github.get(base)).data).get('default_branch'))
  const head = fields(
    (await github.get(`${base}/branches/${encodeURIComponent(branch)}`)).data,
  ).get('commit')
  const commit = fields(head)
  return {
    branch,
    commit: string(commit.get('sha')),
    tree: string(fields(fields(commit.get('commit')).get('tree')).get('sha')),
  }
}

/** A commit by SHA, with its tree. */
async function commitHead(github: GitHub, repository: string, sha: string): Promise<Head> {
  const path = `/repos/${encodedPath(repository)}/git/commits/${encodeURIComponent(sha)}`
  const data = fields((await github.get(path)).data)
  return { commit: string(data.get('sha')), tree: string(fields(data.get('tree')).get('sha')) }
}

/** Every file of a tree, and whether GitHub truncated the listing. */
async function treeFiles(
  github: GitHub,
  repository: string,
  tree: string,
): Promise<{ readonly files: TreeEntry[]; readonly truncated: boolean }> {
  const path = `/repos/${encodedPath(repository)}/git/trees/${tree}?recursive=1`
  const data = fields((await github.get(path)).data)
  const files = array(data.get('tree')).flatMap((value) => {
    const entry = fields(value)
    return entry.get('type') === 'blob'
      ? [
          {
            path: string(entry.get('path')),
            sha: string(entry.get('sha')),
            size: number(entry.get('size')),
          },
        ]
      : []
  })
  return { files, truncated: boolean(data.get('truncated')) }
}

async function downloadBlob(github: GitHub, repository: string, entry: TreeEntry): Promise<string> {
  if (entry.size > MAX_FILE_BYTES) {
    throw new ScanError(entry.path, `the file is larger than ${MAX_FILE_BYTES} bytes`)
  }
  const data = fields(
    (await github.get(`/repos/${encodedPath(repository)}/git/blobs/${entry.sha}`)).data,
  )
  if (data.get('encoding') !== 'base64') {
    throw new ScanError(entry.path, 'GitHub did not return the file content')
  }
  try {
    return utf8.decode(Buffer.from(string(data.get('content')), 'base64'))
  } catch {
    throw new ScanError(entry.path, 'the file is not UTF-8 text')
  }
}

/** Keeps the scanner's purl only when it names a registry package version. */
function purlOf(found: ScannedPackage): string | null {
  return found.version === '' || found.version.includes(':') ? null : found.purl
}

/** Each package's scope as the lockfile records it, by `name@version`; empty when it records none. */
function recordedScopes(path: string, content: string): ReadonlyMap<string, Scope> {
  return posix.basename(path) === 'pnpm-lock.yaml'
    ? (pnpmScopes(content) ?? new Map<string, Scope>())
    : new Map<string, Scope>()
}

/**
 * The packages of a lockfile, with each one's scope: from the bun.lock graph, the pnpm importers,
 * the scanner's dependency groups, else runtime.
 */
function packagesOf(
  path: string,
  content: string,
  scanned: readonly ScannedPackage[],
): LockfilePackage[] {
  const scopes =
    posix.basename(path) === 'bun.lock' ? workspaceScopes(content) : new Map<string, never>()
  const recorded = recordedScopes(path, content)
  return scanned.map((found) => {
    const base = {
      ecosystem: found.ecosystem,
      name: found.name,
      purl: purlOf(found),
      version: found.version,
    }
    if (posix.basename(path) !== 'bun.lock') {
      const scope: Scope = found.groups.includes('dev')
        ? 'dev'
        : (recorded.get(`${found.name}@${found.version}`) ?? 'runtime')
      return { ...base, scope, workspaces: null }
    }
    if (found.version.startsWith('workspace:')) {
      return { ...base, scope: null, workspaces: null }
    }
    const workspaces = scopes.get(`${found.name}@${found.version}`)
    const runtime = workspaces !== undefined && [...workspaces.values()].includes('runtime')
    return {
      ...base,
      scope: runtime ? 'runtime' : 'dev',
      workspaces: workspaces === undefined ? null : Object.fromEntries(workspaces),
    }
  })
}

/** The packages osv-scanner reads from one lockfile, each with its scope. */
async function lockfilePackages(
  scanner: OsvScanner,
  path: string,
  content: string,
  signal?: AbortSignal,
): Promise<LockfilePackage[]> {
  return packagesOf(path, content, await scanLockfile(scanner, path, content, signal))
}

/** A tree entry's inventory: stored before, or downloaded and parsed now. */
async function readInventory(
  collector: Collector,
  repository: string,
  entry: TreeEntry,
): Promise<Inventory> {
  const fileName = posix.basename(entry.path)
  if (await hasContent(collector.database, entry.sha, fileName)) {
    return { blobSha: entry.sha, problem: null }
  }
  try {
    const content = await downloadBlob(collector.github, repository, entry)
    const packages = await lockfilePackages(
      collector.scanner,
      entry.path,
      content,
      collector.signal,
    )
    await saveContent(collector.database, entry.sha, fileName, content, packages)
    return { blobSha: entry.sha, problem: null }
  } catch (error) {
    // A file the scanner or decoder refuses fails the same way next time; anything else is thrown.
    if (error instanceof ScanError || error instanceof SyntaxError) {
      return { blobSha: null, problem: message(error) }
    }
    throw error
  }
}

function unsupportedProblem(path: string): string {
  return `osv-scanner ${OSV_SCANNER.version} has no extractor for ${posix.basename(path)}.`
}

/** Brings one path's snapshot to the tree entry, reading its content only when it is new. */
async function refreshLockfile(
  collector: Collector,
  repository: string,
  commit: string,
  entry: TreeEntry,
  previous: { readonly blobSha: string | null; readonly problem: string | null } | undefined,
): Promise<LockfileReport> {
  const { database } = collector
  const fileName = posix.basename(entry.path)
  const kept = async (): Promise<number | null> => {
    const blob = previous?.blobSha ?? null
    return blob === null ? null : await packageCount(database, blob, fileName)
  }
  if (lockfileSupport(entry.path) === 'unsupported') {
    const problem = unsupportedProblem(entry.path)
    await saveSnapshot(
      database,
      repository,
      entry.path,
      commit,
      { blobSha: null, problem },
      entry.sha,
    )
    return { packages: await kept(), path: entry.path, problem, status: 'unsupported' }
  }
  if (previous?.blobSha === entry.sha) {
    await saveSnapshot(
      database,
      repository,
      entry.path,
      commit,
      { blobSha: entry.sha, problem: null },
      null,
    )
    return {
      packages: await packageCount(database, entry.sha, fileName),
      path: entry.path,
      problem: null,
      status: 'unchanged',
    }
  }
  if (
    previous !== undefined &&
    previous.problem !== null &&
    (await problemBlob(database, repository, entry.path)) === entry.sha
  ) {
    await saveSnapshot(
      database,
      repository,
      entry.path,
      commit,
      { blobSha: null, problem: previous.problem },
      entry.sha,
    )
    return {
      packages: await kept(),
      path: entry.path,
      problem: previous.problem,
      status: 'unreadable',
    }
  }
  const inventory = await readInventory(collector, repository, entry)
  await saveSnapshot(database, repository, entry.path, commit, inventory, entry.sha)
  return inventory.problem === null
    ? {
        packages: await packageCount(database, entry.sha, fileName),
        path: entry.path,
        problem: null,
        status: 'stored',
      }
    : { packages: await kept(), path: entry.path, problem: inventory.problem, status: 'unreadable' }
}

/** The manifests pnpm needs to identify workspace peers, or Bun's remediation inputs. */
function contextFiles(
  lockfilePath: string,
  content: string,
  files: readonly TreeEntry[],
): TreeEntry[] {
  const directory = posix.dirname(lockfilePath)
  const at = (...parts: string[]): string => posix.normalize(posix.join(directory, ...parts))
  if (posix.basename(lockfilePath) === 'pnpm-lock.yaml') {
    const manifests = new Set(pnpmWorkspaces(content).map((path) => at(path, 'package.json')))
    return files.filter((file) => manifests.has(file.path))
  }
  const layout = lockLayout(content)
  const wanted = new Set([
    ...layout.workspaces.flatMap((workspace) => [
      at(workspace, 'package.json'),
      at(workspace, 'bunfig.toml'),
    ]),
    at('bunfig.toml'),
    ...layout.patches.map((patch) => at(patch)),
  ])
  const patches = `${at('patches')}/`
  return files.filter(
    (file) => isBunContext(file.path) && (wanted.has(file.path) || file.path.startsWith(patches)),
  )
}

/** Keep at most one group of response bodies in memory. Paths can share a blob. */
async function cacheBlobs(
  { database, github }: Collector,
  repository: string,
  files: readonly TreeEntry[],
): Promise<void> {
  const distinct = [...new Map(files.map((file) => [file.sha, file])).values()]
  const groups = Array.from(
    { length: Math.ceil(distinct.length / CONCURRENT_REQUESTS) },
    (_, index) => distinct.slice(index * CONCURRENT_REQUESTS, (index + 1) * CONCURRENT_REQUESTS),
  )
  await groups.reduce<Promise<void>>(async (previous, group) => {
    await previous
    const stored = await Promise.all(group.map(async (file) => await hasBlob(database, file.sha)))
    const missing = group.filter((_, index) => stored[index] === false)
    if (missing.length > 0) {
      const blobs = await Promise.all(
        missing.map(async (file) => ({
          content: await downloadBlob(github, repository, file),
          sha: file.sha,
        })),
      )
      await saveBlobs(database, blobs)
    }
  }, Promise.resolve())
}

/** Store only the context of readable Bun and pnpm lockfiles, reusing cached blobs. */
async function refreshContext(
  collector: Collector,
  repository: string,
  commit: string,
  files: readonly TreeEntry[],
): Promise<string | null> {
  const { database } = collector
  const snapshots = await repositorySnapshots(database, repository)
  // An unreadable lockfile keeps its last good snapshot, including that commit's manifests.
  const locks = [...snapshots.values()].filter(
    (snapshot) =>
      snapshot.commit === commit &&
      snapshot.problem === null &&
      ['bun.lock', 'pnpm-lock.yaml'].includes(posix.basename(snapshot.path)),
  )
  let problem: string | null = null
  await inOrder(locks, async (snapshot) => {
    const content = snapshot.blobSha === null ? null : await blobText(database, snapshot.blobSha)
    if (content === null) {
      return
    }
    let context = contextFiles(snapshot.path, content, files)
    try {
      await cacheBlobs(collector, repository, context)
    } catch (error) {
      collector.signal?.throwIfAborted()
      if (posix.basename(snapshot.path) !== 'pnpm-lock.yaml') {
        throw error
      }
      // Peer metadata is supplemental. Keep only the manifests known to match this tree.
      problem = `Incomplete peer dependencies for ${snapshot.path}. ${message(error)}`
      const cached = await Promise.all(
        context.map(async (file) => await hasBlob(database, file.sha)),
      )
      context = context.filter((_, index) => cached[index] === true)
    }
    await saveContext(database, repository, snapshot.path, context)
  })
  return problem
}

/** Stores the workflow files of a tree, downloading only blobs not stored yet, for CI's ignores. */
async function refreshWorkflows(
  collector: Collector,
  repository: string,
  files: readonly TreeEntry[],
  complete: boolean,
): Promise<void> {
  const { database } = collector
  const workflows = files.filter((file) => isWorkflow(file.path))
  await cacheBlobs(collector, repository, workflows)
  await saveWorkflows(database, repository, workflows, complete)
}

/** Refreshes a repository's lockfiles at a branch head. */
async function refreshAt(
  collector: Collector,
  repository: string,
  branch: string,
  head: Head,
): Promise<RepositoryReport> {
  const { database, github } = collector
  const stored = await repositoryState(database, repository)
  const base = { branch, commit: head.commit, problem: null, repository }
  if (stored?.tree === head.tree) {
    await moveToCommit(database, repository, branch, head.commit)
    const snapshots = await repositorySnapshots(database, repository)
    const lockfiles = await Promise.all(
      [...snapshots.values()].map(async (snapshot): Promise<LockfileReport> => ({
        packages:
          snapshot.blobSha === null
            ? null
            : await packageCount(database, snapshot.blobSha, posix.basename(snapshot.path)),
        path: snapshot.path,
        problem: snapshot.problem,
        status: snapshot.problem === null ? 'unchanged' : unchangedProblemStatus(snapshot.path),
      })),
    )
    return { ...base, lockfiles, problem: stored.treeProblem, status: 'unchanged' }
  }
  const { files, truncated } = await treeFiles(github, repository, head.tree)
  const previous = await repositorySnapshots(database, repository)
  const lockfiles = await inOrder(
    files.filter((file) => lockfileSupport(file.path) !== null),
    async (entry) => {
      collector.step?.(`Checking ${entry.path} from GitHub`)
      return await refreshLockfile(
        collector,
        repository,
        head.commit,
        entry,
        previous.get(entry.path),
      )
    },
  )
  const present = new Set(lockfiles.map((lockfile) => lockfile.path))
  // A truncated listing doesn't prove a lockfile is gone.
  if (!truncated) {
    await removeSnapshots(
      database,
      repository,
      [...previous.keys()].filter((path) => !present.has(path)),
    )
  }
  // Update manifests with their lockfiles even when a later workflow download fails.
  collector.step?.('Reading manifests and workflows from GitHub')
  const peerProblem = await refreshContext(collector, repository, head.commit, files)
  await refreshWorkflows(collector, repository, files, !truncated)
  await saveDockerfiles(
    database,
    repository,
    files.map((file) => file.path),
    !truncated,
  )
  const treeProblem = truncated
    ? 'GitHub truncated the tree listing. Some lockfiles and Dockerfiles may be missing.'
    : null
  await saveRepositoryState(database, {
    branch,
    commit: head.commit,
    repository,
    // Retry missing manifests on the next refresh without invalidating Dockerfile discovery.
    tree: peerProblem === null ? head.tree : null,
    treeProblem: treeProblem ?? peerProblem,
  })
  return { ...base, lockfiles, problem: treeProblem, status: 'refreshed' }
}

function unchangedProblemStatus(path: string): LockfileStatus {
  return lockfileSupport(path) === 'unsupported' ? 'unsupported' : 'unreadable'
}

/** Refreshes one repository's default-branch lockfiles; a failure keeps what was stored. */
async function refreshRepository(
  collector: Collector,
  repository: string,
): Promise<RepositoryReport> {
  let branch: string | null = null
  let commit: string | null = null
  try {
    const head = await branchHead(collector.github, repository)
    branch = head.branch
    commit = head.commit
    const report = await refreshAt(collector, repository, head.branch, head)
    await saveLockfileRead(collector.database, repository, null)
    return report
  } catch (error) {
    await saveLockfileRead(collector.database, repository, message(error))
    return { branch, commit, lockfiles: [], problem: message(error), repository, status: 'failed' }
  }
}

/** Refreshes the lockfiles of each repository in turn, then drops contents nothing refers to. */
async function refreshLockfiles(
  collector: Collector,
  repositories: readonly string[],
): Promise<RepositoryReport[]> {
  const reports = await inOrder(
    repositories,
    async (repository) => await refreshRepository(collector, repository),
  )
  await collectGarbage(collector.database)
  return reports
}

function githubFor(connection: GitHubConnection, request: typeof fetch): GitHub {
  if (connection.auth === 'app') {
    if (connection.privateKey === null) {
      throw new Error('Save the GitHub App private key first.')
    }
    return new GitHub(
      { appId: connection.appId, auth: 'app', privateKey: connection.privateKey },
      request,
    )
  }
  if (connection.personalAccessToken === null) {
    throw new Error('Save a personal access token first.')
  }
  return new GitHub({ auth: 'token', personalAccessToken: connection.personalAccessToken }, request)
}

/** Refreshes the lockfiles of every selected repository the connection can read now. */
async function refreshSelectedLockfiles(
  database: Database,
  scanner: OsvScanner,
  connection: GitHubConnection,
  selection: RepositorySelection,
  request: typeof fetch = fetch,
): Promise<{ readonly reports: RepositoryReport[]; readonly unavailable: readonly string[] }> {
  const resolved = await selectedRepositories(connection, selection, request)
  const github = githubFor(connection, request)
  try {
    return {
      reports: await refreshLockfiles({ database, github, scanner }, resolved.repositories),
      unavailable: resolved.unavailable,
    }
  } finally {
    github.close()
  }
}

/** Use the tree this refresh just checked. A retained blob from an older commit is never proof. */
async function branchInventory(
  database: Database,
  branch: RepositoryReport,
): Promise<{ path: string; inventory: Inventory }[] | null> {
  if (branch.status === 'failed' || branch.problem !== null) {
    return null
  }
  const snapshots = await repositorySnapshots(database, branch.repository)
  const entries: { path: string; inventory: Inventory }[] = []
  for (const { path, status } of branch.lockfiles) {
    if (status === 'unsupported') {
      entries.push({ path, inventory: { blobSha: null, problem: unsupportedProblem(path) } })
      continue
    }
    const snapshot = snapshots.get(path)
    if (
      status === 'unreadable' ||
      snapshot?.commit !== branch.commit ||
      snapshot.blobSha === null ||
      snapshot.problem !== null
    ) {
      return null
    }
    entries.push({ path, inventory: { blobSha: snapshot.blobSha, problem: null } })
  }
  return entries
}

/** Keeps the lockfiles at the scanned build's commit, looking up its tree only when needed. */
async function recordBuiltCommit(
  collector: Collector,
  repository: string,
  commit: string,
  branch?: RepositoryReport | null,
): Promise<BuiltReport> {
  const { database, github } = collector
  const previous = await builtCommit(database, repository)
  if (previous?.commit === commit && previous.problem === null) {
    return { commit, lockfiles: await builtReports(database, repository), status: 'available' }
  }
  if (branch?.repository === repository && branch.commit === commit) {
    const entries = await branchInventory(database, branch)
    if (entries !== null) {
      await saveBuilt(database, repository, commit, null, entries)
      return { commit, lockfiles: await builtReports(database, repository), status: 'available' }
    }
  }
  let head: Head
  let files: TreeEntry[]
  try {
    head = await commitHead(github, repository, commit)
    ;({ files } = await treeFiles(github, repository, head.tree))
  } catch (error) {
    const problem =
      error instanceof GitHubError && (error.status === NOT_FOUND || error.status === UNPROCESSABLE)
        ? `GitHub has no commit ${commit} in ${repository}.`
        : message(error)
    await saveBuilt(database, repository, commit, problem, [])
    return { commit, problem, status: 'unknown' }
  }
  const lockfiles = await inOrder(
    files.filter((file) => lockfileSupport(file.path) !== null),
    async (entry) => ({
      inventory:
        lockfileSupport(entry.path) === 'unsupported'
          ? { blobSha: null, problem: unsupportedProblem(entry.path) }
          : await readInventory(collector, repository, entry),
      path: entry.path,
    }),
  )
  await saveBuilt(database, repository, head.commit, null, lockfiles)
  return {
    commit: head.commit,
    lockfiles: await builtReports(database, repository),
    status: 'available',
  }
}

async function builtReports(database: Database, repository: string): Promise<LockfileReport[]> {
  const rows = await database.all(
    'SELECT path, blob_sha, problem FROM built_lockfiles WHERE repository = ? ORDER BY path',
    repository,
  )
  return await Promise.all(
    array(rows).map(async (row): Promise<LockfileReport> => {
      const data = fields(row)
      const path = string(data.get('path'))
      const blob = data.get('blob_sha')
      const problem = data.get('problem')
      return typeof blob === 'string'
        ? {
            packages: await packageCount(database, blob, posix.basename(path)),
            path,
            problem: null,
            status: 'stored',
          }
        : { packages: null, path, problem: string(problem), status: unchangedProblemStatus(path) }
    }),
  )
}

/** A repository's latest lockfile snapshots on its default branch, each with its packages. */
async function storedLockfiles(
  database: Database,
  repository: string,
): Promise<(LockfileSnapshot & { readonly packages: LockfilePackage[] })[]> {
  const snapshots = await repositorySnapshots(database, repository)
  return await Promise.all(
    [...snapshots.values()].map(async (snapshot) => {
      const packages =
        snapshot.blobSha === null
          ? []
          : await contentPackages(database, snapshot.blobSha, posix.basename(snapshot.path))
      return {
        blobSha: snapshot.blobSha,
        commit: snapshot.commit,
        packages,
        path: snapshot.path,
        problem: snapshot.problem,
        problemCommit: snapshot.problemCommit,
        repository: snapshot.repository,
      }
    }),
  )
}

/** The lockfile at `path` in the repository's scanned build, for comparison with the branch. */
async function lockfileAtBuild(
  database: Database,
  repository: string,
  path: string,
): Promise<BuiltLockfile> {
  const build = await builtCommit(database, repository)
  if (build === null) {
    return {
      commit: null,
      problem: 'No scanned build was named for this repository.',
      status: 'unknown',
    }
  }
  if (build.problem !== null) {
    return { commit: build.commit, problem: build.problem, status: 'unknown' }
  }
  const found = await builtLockfile(database, repository, path)
  if (found === null) {
    return { commit: build.commit, status: 'absent' }
  }
  if (found.blobSha === null) {
    return {
      commit: build.commit,
      problem: found.problem ?? 'The lockfile could not be read.',
      status: 'unknown',
    }
  }
  return {
    commit: build.commit,
    packages: await contentPackages(database, found.blobSha, posix.basename(path)),
    status: 'available',
  }
}

export {
  lockfileAtBuild,
  lockfilePackages,
  recordBuiltCommit,
  refreshAt,
  refreshLockfiles,
  refreshSelectedLockfiles,
  storedLockfiles,
}
export { branchHead, commitHead, downloadBlob, githubFor, treeFiles }
export type { BuiltLockfile, BuiltReport, Collector, LockfileReport, RepositoryReport }
