/*
 * Removes what bomscan stored of repositories that left the selection: deselected ones, ones a
 * selected owner no longer has, renamed ones under their old name, and ones the connection lost.
 * Service mappings stay, since they are settings a person made and apply again if the repository
 * is selected again.
 */
import type { Database } from '@tursodatabase/database'

import { isImportStorageKey } from '../shared/import-keys.ts'
import { array, fields, string } from '../shared/json.ts'

/** Every table that holds rows of one repository's inventory, findings or remediation. */
const REPOSITORY_TABLES = [
  'lockfile_repositories',
  'lockfile_reads',
  'lockfile_snapshots',
  'lockfile_context',
  'built_commits',
  'built_lockfiles',
  'repository_workflows',
  'repository_dockerfiles',
  'image_inventories',
  'image_sboms',
  'image_components',
  'image_reads',
  'findings',
  'finding_locations',
  'matches',
  'bun_audits',
  'security_branches',
] as const

/**
 * Every repository with a stored inventory, or a read of its lockfiles or images that failed before
 * anything was stored: the tabs show each, with what couldn't be read.
 */
async function reportedRepositories(database: Database): Promise<string[]> {
  const rows: unknown = await database.all(
    `SELECT repository FROM lockfile_repositories UNION SELECT repository FROM image_inventories
     UNION SELECT repository FROM lockfile_reads UNION SELECT repository FROM image_reads
     ORDER BY repository`,
  )
  return array(rows).map((row) => string(fields(row).get('repository')))
}

/** Every repository bomscan holds anything of. */
async function knownRepositories(database: Database): Promise<string[]> {
  const rows: unknown = await database.all(
    REPOSITORY_TABLES.map((table) => `SELECT repository FROM ${table}`).join(' UNION '),
  )
  return array(rows)
    .map((row) => string(fields(row).get('repository')))
    .toSorted()
}

/**
 * Removes every stored repository `keep` refuses, preserving imported targets; the refresh that
 * calls this drops the contents nothing refers to any more once it has collected.
 */
async function pruneRepositories(
  database: Database,
  keep: (repository: string) => boolean,
): Promise<string[]> {
  const removed = (await knownRepositories(database)).filter(
    (repository) => !isImportStorageKey(repository) && !keep(repository),
  )
  if (removed.length === 0) {
    return []
  }
  await database.batch(
    removed.flatMap((repository) =>
      REPOSITORY_TABLES.map((table) => ({
        args: [repository],
        sql: `DELETE FROM ${table} WHERE repository = ?`,
      })),
    ),
    'immediate',
  )
  return removed
}

export { knownRepositories, pruneRepositories, reportedRepositories }
