/*
 * What remediation reads beside the findings: Bun's plan for each bun.lock on a default branch,
 * and the bun.lock of each `security-fixes/bun` branch the shared workflow keeps. Both are
 * replaced at each refresh; a run that fails keeps the last plan of the same lockfile content.
 */
import type { Database } from '@tursodatabase/database'

import { array, fields, number, optional, parse, string } from '../shared/json.ts'

/** The stored outcome of auditing one bun.lock. */
interface StoredAudit {
  readonly path: string
  /** The lockfile blob the plan is for. */
  readonly blobSha: string
  readonly bunVersion: string | null
  readonly ranAt: number
  /** The raw JSON of `bun audit fix --dry-run --json` and `bun audit --json`; null before one ran. */
  readonly plan: string | null
  readonly advisories: string | null
  /** Why the last run failed; a plan of the same blob from before stays. */
  readonly error: string | null
}

/** A `security-fixes/bun` branch's bun.lock for one lockfile path of the default branch. */
interface SecurityBranch {
  readonly path: string
  readonly branch: string
  /** The branch head; null when the branch doesn't exist. */
  readonly commit: string | null
  /** `ecosystem name version` of every package its bun.lock installs; null when unread. */
  readonly packages: readonly (readonly [string, string, string])[] | null
  /** Why its bun.lock couldn't be read, or that the branch has none at the path. */
  readonly problem: string | null
  readonly checkedAt: number
}

function auditOf(row: unknown): StoredAudit {
  const data = fields(row)
  return {
    advisories: optional(data.get('advisories'), string),
    blobSha: string(data.get('blob_sha')),
    bunVersion: optional(data.get('bun_version'), string),
    error: optional(data.get('error'), string),
    path: string(data.get('path')),
    plan: optional(data.get('plan'), string),
    ranAt: number(data.get('ran_at')),
  }
}

/** A repository's stored audits, by lockfile path. */
async function storedAudits(
  database: Database,
  repository: string,
): Promise<Map<string, StoredAudit>> {
  const rows: unknown = await database.all(
    'SELECT * FROM bun_audits WHERE repository = ? ORDER BY path',
    repository,
  )
  return new Map(
    array(rows).map((row) => {
      const audit = auditOf(row)
      return [audit.path, audit]
    }),
  )
}

/**
 * Records an audit. A failed run keeps the plan before it only when that plan is for the same
 * lockfile content; for new content the plan is gone, since it described another lockfile.
 */
async function saveAudit(
  database: Database,
  repository: string,
  audit: Omit<StoredAudit, 'plan' | 'advisories'> & {
    readonly output: { readonly plan: string; readonly advisories: string } | null
  },
): Promise<void> {
  const previous = (await storedAudits(database, repository)).get(audit.path)
  const kept = audit.output ?? (previous?.blobSha === audit.blobSha ? previous : null)
  await database.run(
    'INSERT OR REPLACE INTO bun_audits VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    repository,
    audit.path,
    audit.blobSha,
    audit.output === null ? (previous?.bunVersion ?? audit.bunVersion) : audit.bunVersion,
    audit.ranAt,
    kept?.plan ?? null,
    kept?.advisories ?? null,
    audit.error,
  )
}

/** Forgets the audits of lockfiles a repository no longer has. */
async function keepAudits(
  database: Database,
  repository: string,
  paths: readonly string[],
): Promise<void> {
  const stale = [...(await storedAudits(database, repository)).keys()].filter(
    (path) => !paths.includes(path),
  )
  await database.batch(
    stale.map((path) => ({
      args: [repository, path],
      sql: 'DELETE FROM bun_audits WHERE repository = ? AND path = ?',
    })),
    'write',
  )
}

function packagesOf(value: unknown): SecurityBranch['packages'] {
  if (value === null || value === undefined) {
    return null
  }
  return array(parse(string(value))).map((entry) => {
    const [ecosystem, name, version] = array(entry).map((part) => string(part))
    return [ecosystem ?? '', name ?? '', version ?? ''] as const
  })
}

function branchOf(row: unknown): SecurityBranch & { readonly blobSha: string | null } {
  const data = fields(row)
  return {
    blobSha: optional(data.get('blob_sha'), string),
    branch: string(data.get('branch')),
    checkedAt: number(data.get('checked_at')),
    commit: optional(data.get('commit_sha'), string),
    packages: packagesOf(data.get('packages')),
    path: string(data.get('path')),
    problem: optional(data.get('problem'), string),
  }
}

/** A repository's stored security fix branches, by the lockfile path each covers. */
async function storedSecurityBranches(
  database: Database,
  repository: string,
): Promise<Map<string, SecurityBranch & { readonly blobSha: string | null }>> {
  const rows: unknown = await database.all(
    'SELECT * FROM security_branches WHERE repository = ? ORDER BY path',
    repository,
  )
  return new Map(
    array(rows).map((row) => {
      const branch = branchOf(row)
      return [branch.path, branch]
    }),
  )
}

/** Replaces a repository's security fix branches with the ones read now. */
async function saveSecurityBranches(
  database: Database,
  repository: string,
  branches: readonly (SecurityBranch & { readonly blobSha: string | null })[],
): Promise<void> {
  await database.batch(
    [
      { args: [repository], sql: 'DELETE FROM security_branches WHERE repository = ?' },
      ...branches.map((entry) => ({
        args: [
          repository,
          entry.path,
          entry.branch,
          entry.commit,
          entry.blobSha,
          entry.packages === null ? null : JSON.stringify(entry.packages),
          entry.problem,
          entry.checkedAt,
        ],
        sql: 'INSERT INTO security_branches VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      })),
    ],
    'write',
  )
}

export { keepAudits, saveAudit, saveSecurityBranches, storedAudits, storedSecurityBranches }
export type { SecurityBranch, StoredAudit }
