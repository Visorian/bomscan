/*
 * Runs Bun's plan for every stored bun.lock at each refresh. Advisories change without a commit,
 * so the plan is made again like the OSV match; it reads nothing from GitHub.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { auditLockfile } from './bun-audit.ts'
import type { BunTool } from './bun-audit.ts'
import { storedRepositories } from './findings.ts'
import { blobText, lockfileContext, repositorySnapshots } from './lockfile-store.ts'
import { keepAudits, saveAudit } from './remediation-store.ts'

/** The outcome of planning one bun.lock. */
interface AuditReport {
  readonly repository: string
  readonly path: string
  readonly error: string | null
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

async function inOrder<T, R>(items: readonly T[], map: (item: T) => Promise<R>): Promise<R[]> {
  return await items.reduce<Promise<R[]>>(
    async (done, item) => [...(await done), await map(item)],
    Promise.resolve([]),
  )
}

/** Plans each readable bun.lock of a repository's default branch, one after the other. */
async function auditRepository(
  database: Database,
  bun: BunTool | Error,
  repository: string,
  onAudit?: (repository: string, path: string) => void,
): Promise<AuditReport[]> {
  const snapshots = [...(await repositorySnapshots(database, repository)).values()].filter(
    (snapshot) => posix.basename(snapshot.path) === 'bun.lock' && snapshot.blobSha !== null,
  )
  await keepAudits(
    database,
    repository,
    snapshots.map((snapshot) => snapshot.path),
  )
  return await inOrder(snapshots, async (snapshot) => {
    onAudit?.(repository, snapshot.path)
    const blobSha = snapshot.blobSha ?? ''
    const base = { blobSha, path: snapshot.path, ranAt: Date.now() }
    let problem: string | null = null
    let output: Awaited<ReturnType<typeof auditLockfile>> | null = null
    if (bun instanceof Error) {
      problem = bun.message
    } else {
      try {
        const content = await blobText(database, blobSha)
        if (content === null) {
          throw new Error(`The content of ${snapshot.path} is not stored.`)
        }
        const context = await lockfileContext(database, repository, snapshot.path)
        output = await auditLockfile(bun, snapshot.path, content, context)
      } catch (error) {
        problem = message(error)
      }
    }
    await saveAudit(database, repository, {
      ...base,
      bunVersion: bun instanceof Error ? null : bun.version,
      error: problem,
      output,
    })
    return { error: problem, path: snapshot.path, repository }
  })
}

/** Plans the bun.lock files of every repository with stored lockfiles that `inScope` takes. */
async function auditAll(
  database: Database,
  bun: BunTool | Error,
  inScope: (repository: string) => boolean = () => true,
  onAudit?: (repository: string, path: string) => void,
): Promise<AuditReport[]> {
  const repositories = (await storedRepositories(database)).filter((repository) =>
    inScope(repository),
  )
  return (
    await inOrder(
      repositories,
      async (repository) => await auditRepository(database, bun, repository, onAudit),
    )
  ).flat()
}

export { auditAll, auditRepository }
export type { AuditReport }
