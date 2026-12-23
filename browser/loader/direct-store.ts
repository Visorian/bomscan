import { findingKey } from '../../packages/matching/src/osv-findings.ts'
import type { FeedFinding } from '../../shared/findings-model.ts'
import { array, fields, number } from '../../shared/json.ts'
import { publicRepositoryNames } from '../../shared/settings-model.ts'
import type { BrowserRecord } from './direct-inventory.ts'

interface Snapshot extends BrowserRecord {
  readonly findings: readonly FeedFinding[]
  readonly document: unknown
}

interface Selection {
  readonly revision: number
  readonly names: readonly string[]
}

const selectionKey = 'selection'
const store = 'scans'
const database = new Promise<IDBDatabase>((resolve, reject) => {
  const opening = indexedDB.open(`bomscan:${new URL('.', location.href).pathname}`, 1)
  opening.addEventListener('upgradeneeded', () => {
    opening.result.createObjectStore(store)
  })
  opening.addEventListener('success', () => {
    resolve(opening.result)
  })
  opening.addEventListener('error', () => {
    reject(opening.error ?? new Error('Browser storage is unavailable.'))
  })
})

async function read(key?: string): Promise<unknown> {
  const db = await database
  const rows = db.transaction(store).objectStore(store)
  return await new Promise<unknown>((resolve, reject) => {
    const request = key === undefined ? rows.getAll() : rows.get(key)
    request.addEventListener('success', () => {
      resolve(request.result)
    })
    request.addEventListener('error', () => {
      reject(request.error ?? new Error('Could not read the saved scan.'))
    })
  })
}

async function change(write: (rows: IDBObjectStore) => void): Promise<void> {
  const db = await database
  const transaction = db.transaction(store, 'readwrite')
  await new Promise<void>((resolve, reject) => {
    transaction.addEventListener('complete', () => {
      resolve()
    })
    transaction.addEventListener('abort', () => {
      reject(
        transaction.error ?? new Error('Could not save this scan. Check your browser storage.'),
      )
    })
    write(transaction.objectStore(store))
  })
}

async function selection(): Promise<Selection> {
  const value = await read(selectionKey)
  if (value === undefined) {
    return { revision: 0, names: [] }
  }
  const entry = fields(value)
  return {
    revision: number(entry.get('revision')),
    names: publicRepositoryNames(entry.get('names')),
  }
}

async function select(
  previous: Selection,
  names: readonly string[],
  unavailable: readonly Snapshot[],
): Promise<void> {
  await change((rows) => {
    rows.put({ names, revision: previous.revision + 1 }, selectionKey)
    for (const entry of unavailable) {
      rows.put(entry, entry.repository.repository)
    }
    for (const name of previous.names) {
      if (!names.includes(name)) {
        rows.delete(name)
      }
    }
  })
}

// The versioned object store contains two record types, selections and scans.
function isSnapshot(entry: unknown): entry is Snapshot {
  return (
    typeof entry === 'object' &&
    entry !== null &&
    'repository' in entry &&
    'matches' in entry &&
    Array.isArray(entry.matches) &&
    'findings' in entry &&
    Array.isArray(entry.findings)
  )
}

async function snapshots(): Promise<Snapshot[]> {
  return array(await read()).filter((entry) => isSnapshot(entry))
}

async function snapshot(name: string): Promise<Snapshot | undefined> {
  const entry = await read(name)
  return isSnapshot(entry) ? entry : undefined
}

async function save(scan: Snapshot): Promise<void> {
  await change((rows) => {
    rows.put(scan, scan.repository.repository)
  })
}

/** Choose the suffix inside the write transaction, after OSV finishes. Other
 * tabs may be saving the same revision with different options or inputs. */
async function insertBuild(scan: Snapshot): Promise<string> {
  const base = scan.repository.repository
  let key = base
  await change((rows) => {
    const keys = rows.getAllKeys(IDBKeyRange.bound(base, `${base}\uFFFF`))
    keys.addEventListener('success', () => {
      const existing = new Set(keys.result)
      for (let suffix = 2; existing.has(key); suffix += 1) {
        key = `${base}-${suffix}`
      }
      rows.add(
        {
          ...scan,
          repository: { ...scan.repository, repository: key },
          findings: scan.findings.map((finding) => ({
            ...finding,
            repository: key,
            key: `${key} ${findingKey(finding)}`,
          })),
        },
        key,
      )
    })
  })
  return key
}

async function remove(name: string): Promise<void> {
  await change((rows) => {
    rows.delete(name)
  })
}

export { insertBuild, remove, save, select, selection, snapshot, snapshots }
export type { Snapshot }
