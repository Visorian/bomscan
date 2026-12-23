/*
 * Stored lockfile inventories. File contents and their packages are kept once per git blob, so a
 * lockfile that didn't change is never read or parsed again: the latest snapshot of each
 * repository path and the lockfiles of the build CI scanned refer to them by blob SHA.
 */
import type { Database } from '@tursodatabase/database'
import type { Scope } from '@visorian/bomscan-matching'

import { array, fields, nullable, number, oneOf, optional, parse, string } from '../shared/json.ts'
import { inventoryInserts } from './database.ts'

/** One package a lockfile installs. */
interface LockfilePackage {
  readonly ecosystem: string
  readonly name: string
  readonly version: string
  /** Null when the scanner's identity isn't a registry package, such as a workspace or git link. */
  readonly purl: string | null
  /** Runtime or dev; null for the repository's own workspace packages. */
  readonly scope: Scope | null
  /** For a bun.lock, each workspace path that installs the package, and its scope there. */
  readonly workspaces: Readonly<Record<string, Scope>> | null
}

/** The latest snapshot of one lockfile path on a repository's default branch. */
interface LockfileSnapshot {
  readonly repository: string
  readonly path: string
  /** The blob of the last content read successfully, and the newest commit that has it. */
  readonly blobSha: string | null
  readonly commit: string | null
  /** Why the current content couldn't be read, and at which commit; the snapshot above stays. */
  readonly problem: string | null
  readonly problemCommit: string | null
}

/** A blob read for a lockfile, or the reason it couldn't be. */
type Inventory =
  | { readonly blobSha: string; readonly problem: null }
  | { readonly blobSha: null; readonly problem: string }

function workspacesOf(value: unknown): Readonly<Record<string, Scope>> | null {
  if (value === null) {
    return null
  }
  return Object.fromEntries(
    [...fields(parse(string(value)))].map(([path, scope]) => {
      return [path, oneOf(scope, ['runtime', 'dev'])]
    }),
  )
}

function packageOf(row: unknown): LockfilePackage {
  const data = fields(row)
  return {
    ecosystem: string(data.get('ecosystem')),
    name: string(data.get('name')),
    purl: optional(data.get('purl'), string),
    scope: nullable(data.get('scope'), (scope) => oneOf(scope, ['runtime', 'dev'])),
    version: string(data.get('version')),
    workspaces: workspacesOf(data.get('workspaces')),
  }
}

function snapshotOf(row: unknown): LockfileSnapshot {
  const data = fields(row)
  return {
    blobSha: optional(data.get('blob_sha'), string),
    commit: optional(data.get('commit_sha'), string),
    path: string(data.get('path')),
    problem: optional(data.get('problem'), string),
    problemCommit: optional(data.get('problem_commit'), string),
    repository: string(data.get('repository')),
  }
}

/** Whether a blob's content is stored, and as which lockfile it was parsed. */
async function hasContent(database: Database, blobSha: string, fileName: string): Promise<boolean> {
  const row: unknown = await database.get(
    'SELECT 1 FROM lockfile_contents WHERE blob_sha = ? AND file_name = ?',
    blobSha,
    fileName,
  )
  return row !== undefined
}

async function hasBlob(database: Database, sha: string): Promise<boolean> {
  return (await database.get('SELECT 1 FROM repository_blobs WHERE sha = ?', sha)) !== undefined
}

async function blobText(database: Database, sha: string): Promise<string | null> {
  const row: unknown = await database.get('SELECT content FROM repository_blobs WHERE sha = ?', sha)
  return row === undefined ? null : string(fields(row).get('content'))
}

async function saveBlobs(
  database: Database,
  blobs: readonly { readonly sha: string; readonly content: string }[],
): Promise<void> {
  await database.batch(
    blobs.map(({ sha, content }) => ({
      args: [sha, content],
      sql: 'INSERT OR IGNORE INTO repository_blobs VALUES (?, ?)',
    })),
    'write',
  )
}

/** Stores a lockfile's content and its packages, once per blob and file name. */
async function saveContent(
  database: Database,
  blobSha: string,
  fileName: string,
  content: string,
  packages: readonly LockfilePackage[],
): Promise<void> {
  await database.batch(
    [
      { args: [blobSha, content], sql: 'INSERT OR IGNORE INTO repository_blobs VALUES (?, ?)' },
      {
        args: [blobSha, fileName],
        sql: 'DELETE FROM lockfile_packages WHERE blob_sha = ? AND file_name = ?',
      },
      ...inventoryInserts(
        'lockfile_packages',
        packages.map((found) => [
          blobSha,
          fileName,
          found.ecosystem,
          found.name,
          found.version,
          found.purl,
          found.scope,
          found.workspaces === null ? null : JSON.stringify(found.workspaces),
        ]),
      ),
      {
        args: [blobSha, fileName, packages.length],
        sql: 'INSERT OR REPLACE INTO lockfile_contents VALUES (?, ?, ?)',
      },
    ],
    'write',
  )
}

/** The packages stored for a blob parsed as `fileName`. */
async function contentPackages(
  database: Database,
  blobSha: string,
  fileName: string,
): Promise<LockfilePackage[]> {
  const rows = await database.all(
    'SELECT ecosystem, name, version, purl, scope, workspaces FROM lockfile_packages WHERE blob_sha = ? AND file_name = ? ORDER BY ecosystem, name, version',
    blobSha,
    fileName,
  )
  return array(rows).map((row) => packageOf(row))
}

async function packageCount(
  database: Database,
  blobSha: string,
  fileName: string,
): Promise<number> {
  const row: unknown = await database.get(
    'SELECT package_count FROM lockfile_contents WHERE blob_sha = ? AND file_name = ?',
    blobSha,
    fileName,
  )
  return row === undefined ? 0 : number(fields(row).get('package_count'))
}

/** Removes contents and packages nothing refers to any more. */
async function collectGarbage(database: Database): Promise<void> {
  const referenced = `
    SELECT blob_sha FROM lockfile_snapshots WHERE blob_sha IS NOT NULL
    UNION SELECT blob_sha FROM built_lockfiles WHERE blob_sha IS NOT NULL`
  await database.batch(
    [
      `DELETE FROM lockfile_packages WHERE blob_sha NOT IN (${referenced})`,
      `DELETE FROM lockfile_contents WHERE blob_sha NOT IN (${referenced})`,
      `DELETE FROM repository_blobs WHERE sha NOT IN (${referenced}
        UNION SELECT blob_sha FROM lockfile_context UNION SELECT blob_sha FROM repository_workflows)`,
    ],
    'write',
  )
}

/** The latest snapshots of a repository's lockfiles, by path. */
async function repositorySnapshots(
  database: Database,
  repository: string,
): Promise<Map<string, LockfileSnapshot>> {
  const rows = await database.all(
    'SELECT * FROM lockfile_snapshots WHERE repository = ? ORDER BY path',
    repository,
  )
  return new Map(
    array(rows).map((row) => {
      const snapshot = snapshotOf(row)
      return [snapshot.path, snapshot]
    }),
  )
}

/** The blob a snapshot's last failure was for, so the same content isn't read again. */
async function problemBlob(
  database: Database,
  repository: string,
  path: string,
): Promise<string | null> {
  const row: unknown = await database.get(
    'SELECT problem_blob FROM lockfile_snapshots WHERE repository = ? AND path = ?',
    repository,
    path,
  )
  return row === undefined ? null : optional(fields(row).get('problem_blob'), string)
}

/** Records the snapshot of `path` at `commit`; a problem keeps the content read before it. */
async function saveSnapshot(
  database: Database,
  repository: string,
  path: string,
  commit: string,
  inventory: Inventory,
  failedBlob: string | null,
): Promise<void> {
  await (inventory.problem === null
    ? database.run(
        `INSERT INTO lockfile_snapshots VALUES (?, ?, ?, ?, NULL, NULL, NULL)
         ON CONFLICT (repository, path) DO UPDATE SET blob_sha = excluded.blob_sha,
           commit_sha = excluded.commit_sha, problem = NULL, problem_blob = NULL, problem_commit = NULL`,
        repository,
        path,
        inventory.blobSha,
        commit,
      )
    : database.run(
        `INSERT INTO lockfile_snapshots VALUES (?, ?, NULL, NULL, ?, ?, ?)
         ON CONFLICT (repository, path) DO UPDATE SET problem = excluded.problem,
           problem_blob = excluded.problem_blob, problem_commit = excluded.problem_commit`,
        repository,
        path,
        inventory.problem,
        failedBlob,
        commit,
      ))
}

/** Drops the snapshots of paths the branch no longer has. */
async function removeSnapshots(
  database: Database,
  repository: string,
  paths: readonly string[],
): Promise<void> {
  await database.batch(
    paths.flatMap((path) => [
      {
        args: [repository, path],
        sql: 'DELETE FROM lockfile_snapshots WHERE repository = ? AND path = ?',
      },
      {
        args: [repository, path],
        sql: 'DELETE FROM lockfile_context WHERE repository = ? AND lockfile_path = ?',
      },
    ]),
    'write',
  )
}

async function saveContext(
  database: Database,
  repository: string,
  lockfilePath: string,
  files: readonly { readonly path: string; readonly sha: string }[],
): Promise<void> {
  await database.batch(
    [
      {
        args: [repository, lockfilePath],
        sql: 'DELETE FROM lockfile_context WHERE repository = ? AND lockfile_path = ?',
      },
      ...files.map((file) => ({
        args: [repository, lockfilePath, file.path, file.sha],
        sql: 'INSERT INTO lockfile_context VALUES (?, ?, ?, ?)',
      })),
    ],
    'write',
  )
}

/** The commit and tree last read for a repository's branch. */
async function repositoryState(
  database: Database,
  repository: string,
): Promise<{ readonly tree: string | null; readonly treeProblem: string | null } | null> {
  const row: unknown = await database.get(
    'SELECT tree_sha, tree_problem FROM lockfile_repositories WHERE repository = ?',
    repository,
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  return {
    tree: optional(data.get('tree_sha'), string),
    treeProblem: optional(data.get('tree_problem'), string),
  }
}

/**
 * Records the branch head. `tree` is the tree whose lockfiles were all read, or null while some
 * still need reading; a head that keeps the tree moves the commit of every snapshot along.
 */
async function saveRepositoryState(
  database: Database,
  state: {
    readonly repository: string
    readonly branch: string
    readonly commit: string
    readonly tree: string | null
    readonly treeProblem: string | null
  },
): Promise<void> {
  await database.run(
    `INSERT INTO lockfile_repositories VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT (repository) DO UPDATE SET branch = excluded.branch, commit_sha = excluded.commit_sha,
       tree_sha = excluded.tree_sha, tree_problem = excluded.tree_problem, checked_at = excluded.checked_at`,
    state.repository,
    state.branch,
    state.commit,
    state.tree,
    state.treeProblem,
    Date.now(),
  )
}

/** Moves a repository whose tree didn't change to a new head commit, reading nothing. */
async function moveToCommit(
  database: Database,
  repository: string,
  branch: string,
  commit: string,
): Promise<void> {
  await database.batch(
    [
      {
        args: [branch, commit, Date.now(), repository],
        sql: 'UPDATE lockfile_repositories SET branch = ?, commit_sha = ?, checked_at = ? WHERE repository = ?',
      },
      {
        args: [commit, repository],
        sql: 'UPDATE lockfile_snapshots SET commit_sha = ? WHERE repository = ? AND problem IS NULL',
      },
      {
        args: [commit, repository],
        sql: 'UPDATE lockfile_snapshots SET problem_commit = ? WHERE repository = ? AND problem IS NOT NULL',
      },
    ],
    'write',
  )
}

/** The build commit last named for a repository, if any. */
async function builtCommit(
  database: Database,
  repository: string,
): Promise<{ readonly commit: string; readonly problem: string | null } | null> {
  const row: unknown = await database.get(
    'SELECT commit_sha, problem FROM built_commits WHERE repository = ?',
    repository,
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  return { commit: string(data.get('commit_sha')), problem: optional(data.get('problem'), string) }
}

/** Replaces the lockfiles kept for a repository's scanned build. */
async function saveBuilt(
  database: Database,
  repository: string,
  commit: string,
  problem: string | null,
  lockfiles: readonly { readonly path: string; readonly inventory: Inventory }[],
): Promise<void> {
  await database.batch(
    [
      {
        args: [repository, commit, problem, Date.now()],
        sql: 'INSERT OR REPLACE INTO built_commits VALUES (?, ?, ?, ?)',
      },
      { args: [repository], sql: 'DELETE FROM built_lockfiles WHERE repository = ?' },
      ...lockfiles.map((lockfile) => ({
        args: [repository, lockfile.path, lockfile.inventory.blobSha, lockfile.inventory.problem],
        sql: 'INSERT INTO built_lockfiles VALUES (?, ?, ?, ?)',
      })),
    ],
    'write',
  )
}

/** The lockfile at a repository's scanned build: its blob, the reason it is unknown, or absence. */
async function builtLockfile(
  database: Database,
  repository: string,
  path: string,
): Promise<{ readonly blobSha: string | null; readonly problem: string | null } | null> {
  const row: unknown = await database.get(
    'SELECT blob_sha, problem FROM built_lockfiles WHERE repository = ? AND path = ?',
    repository,
    path,
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  return {
    blobSha: optional(data.get('blob_sha'), string),
    problem: optional(data.get('problem'), string),
  }
}

/** Workspace manifests, plus bunfig.toml and patches for Bun remediation. */
async function lockfileContext(
  database: Database,
  repository: string,
  lockfilePath: string,
): Promise<{ readonly path: string; readonly content: string }[]> {
  const rows = await database.all(
    `SELECT context.path, blob.content FROM lockfile_context AS context
     JOIN repository_blobs AS blob ON blob.sha = context.blob_sha
     WHERE context.repository = ? AND context.lockfile_path = ? ORDER BY context.path`,
    repository,
    lockfilePath,
  )
  return array(rows).map((row) => {
    const data = fields(row)
    return { content: string(data.get('content')), path: string(data.get('path')) }
  })
}

/**
 * Records a repository's workflow files. A complete listing replaces them; a truncated one only
 * adds and updates, since it doesn't prove a workflow is gone.
 */
async function saveWorkflows(
  database: Database,
  repository: string,
  files: readonly { readonly path: string; readonly sha: string }[],
  complete: boolean,
): Promise<void> {
  await database.batch(
    [
      ...(complete
        ? [{ args: [repository], sql: 'DELETE FROM repository_workflows WHERE repository = ?' }]
        : []),
      ...files.map((file) => ({
        args: [repository, file.path, file.sha],
        sql: 'INSERT OR REPLACE INTO repository_workflows VALUES (?, ?, ?)',
      })),
    ],
    'write',
  )
}

/** The text of each stored workflow of a repository. */
async function workflowTexts(database: Database, repository: string): Promise<string[]> {
  const rows: unknown = await database.all(
    `SELECT blob.content FROM repository_workflows AS workflow
     JOIN repository_blobs AS blob ON blob.sha = workflow.blob_sha
     WHERE workflow.repository = ? ORDER BY workflow.path`,
    repository,
  )
  return array(rows).map((row) => string(fields(row).get('content')))
}

export {
  blobText,
  builtCommit,
  builtLockfile,
  collectGarbage,
  contentPackages,
  hasBlob,
  hasContent,
  lockfileContext,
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
  workflowTexts,
}
export type { Inventory, LockfilePackage, LockfileSnapshot }
