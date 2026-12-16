import { mkdir, readdir, rm, stat } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'

import { connect } from '@tursodatabase/database'
import type { Database } from '@tursodatabase/database'

import { array, number } from '../shared/json.ts'
import { migrations as releasedMigrations } from './migrations.ts'
import type { Migration } from './migrations.ts'

const keptBackups = 5
const backupName = /-v\d+\.db$/u
const stampSeparators = /[:.]/gu

// A batch runs in a single transaction, but Turso still prepares every statement.
// Limit each insert to at most 900 parameters (nine columns per component).
const INSERT_ROWS = 100

export function inventoryInserts(
  table: 'image_components' | 'lockfile_packages',
  rows: readonly unknown[][],
): { sql: string; args: unknown[] }[] {
  const values = table === 'image_components' ? '(?,?,?,?,?,?,?,?,?)' : '(?,?,?,?,?,?,?,?)'
  return Array.from({ length: Math.ceil(rows.length / INSERT_ROWS) }, (_, index) => {
    const group = rows.slice(index * INSERT_ROWS, (index + 1) * INSERT_ROWS)
    return {
      args: group.flat(),
      sql: `INSERT INTO ${table} VALUES ${group.map(() => values).join(',')}`,
    }
  })
}

/** Copies the database before migrating it, keeping the newest few copies beside it. */
async function backUp(database: Database, filename: string, version: number): Promise<void> {
  const directory = join(dirname(filename), 'backups')
  const name = basename(filename, '.db')
  await mkdir(directory, { recursive: true })
  const stamp = new Date().toISOString().replaceAll(stampSeparators, '-')
  // The time leads so that names sort by age.
  const target = join(directory, `${name}-${stamp}-v${version}.db`)
  await database.exec(`VACUUM INTO '${target.replaceAll("'", "''")}'`)
  // The copy is self-contained; VACUUM INTO only leaves an empty WAL beside it.
  const sidecar = await stat(`${target}-wal`).catch(() => null)
  if (sidecar?.size === 0) {
    await rm(`${target}-wal`)
  }
  const files = await readdir(directory)
  const copies = files
    .filter((file) => file.startsWith(`${name}-`) && backupName.test(file))
    // ISO times in the names sort by age in code unit order.
    .toSorted()
  await Promise.all(
    copies
      .slice(0, -keptBackups)
      .flatMap((file) => [file, `${file}-wal`])
      .map(async (file) => {
        await rm(join(directory, file), { force: true })
      }),
  )
}

/** Applies migrations in order, each in its own transaction. */
async function apply(database: Database, migrations: readonly Migration[]): Promise<void> {
  const [migration, ...rest] = migrations
  if (migration === undefined) {
    return
  }
  await database.transactionAsync(async (transaction) => {
    await migration.up(transaction)
    await transaction.run('INSERT INTO schema_version VALUES (?)', migration.version)
  })()
  await apply(database, rest)
}

async function migrate(
  database: Database,
  filename: string,
  migrations: readonly Migration[],
): Promise<void> {
  await database.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)')
  const versions = await database.prepare('SELECT version FROM schema_version')
  const rows: unknown = await versions.pluck(true).all()
  const applied = new Set(array(rows).map((version) => number(version)))
  const current = Math.max(0, ...applied)
  const known = Math.max(0, ...migrations.map((migration) => migration.version))
  if (current > known) {
    throw new Error(
      `${filename} has schema version ${current}, but this build only knows up to ${known}. Deploy a newer build or restore a backup from ${join(dirname(filename), 'backups')}.`,
    )
  }
  const pending = migrations.filter((migration) => !applied.has(migration.version))
  if (pending.length === 0) {
    return
  }
  if (applied.size > 0) {
    await backUp(database, filename, current)
  }
  await apply(database, pending)
}

/** Opens the database and brings its schema up to date. Pass migrations only to build older schemas in tests. */
export async function openDatabase(
  filename = resolve('.data/bomscan.db'),
  migrations = releasedMigrations,
): Promise<Database> {
  await mkdir(dirname(filename), { recursive: true })
  const database = await connect(filename)
  try {
    await migrate(database, filename, migrations)
  } catch (error) {
    await database.close()
    throw error
  }
  return database
}
