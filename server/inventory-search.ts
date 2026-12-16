import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { array, fields, string } from '../shared/json.ts'
import { filterCandidates, hitsOf, parseQuery } from './inventory-query.ts'
import type { Candidate, SearchResult } from './inventory-query.ts'
import { advisoryIndex } from './inventory.ts'
import { identityOfPurl, normalizedVersion, packageKey } from './package-identity.ts'

const NAME_SEPARATORS = /[-_.]/gu

/** A LIKE pattern for a name's last segment that any of `-`, `_` and `.` may separate. */
function likePattern(name: string): string {
  const segment = name.toLowerCase().split('/').at(-1) ?? name
  return `%${segment.replaceAll(NAME_SEPARATORS, '_')}%`
}

async function lockfileCandidates(
  database: Database,
  repositories: readonly string[],
  pattern: string,
): Promise<Candidate[]> {
  const rows: unknown = await database.all(
    `SELECT s.repository, s.path, s.commit_sha, p.file_name, p.ecosystem, p.name, p.version, p.scope
     FROM lockfile_snapshots s
     JOIN lockfile_packages p ON p.blob_sha = s.blob_sha
     WHERE lower(p.name) LIKE ?`,
    pattern,
  )
  const wanted = new Set(repositories)
  return array(rows).flatMap((value): Candidate[] => {
    const row = fields(value)
    const repository = string(row.get('repository'))
    const path = string(row.get('path'))
    if (!wanted.has(repository) || string(row.get('file_name')) !== posix.basename(path)) {
      return []
    }
    const scope = row.get('scope')
    const commit = row.get('commit_sha')
    return [
      {
        at: typeof commit === 'string' ? commit : null,
        identity: {
          ecosystem: string(row.get('ecosystem')),
          name: string(row.get('name')),
          version: string(row.get('version')),
        },
        kind: 'lockfile',
        path,
        repository,
        scope: scope === 'runtime' || scope === 'dev' ? scope : null,
      },
    ]
  })
}

async function imageCandidates(
  database: Database,
  repositories: readonly string[],
  pattern: string,
): Promise<Candidate[]> {
  const rows: unknown = await database.all(
    `SELECT c.repository, c.service, s.reference, c.purl
     FROM image_components c
     JOIN image_sboms s ON s.repository = c.repository AND s.service = c.service
     WHERE c.type NOT IN ('file', 'operating-system')
       AND (lower(c.purl) LIKE ? OR lower(c.name) LIKE ?)`,
    pattern,
    pattern,
  )
  const wanted = new Set(repositories)
  return array(rows).flatMap((value): Candidate[] => {
    const row = fields(value)
    const repository = string(row.get('repository'))
    const purl = row.get('purl')
    const identity = typeof purl === 'string' ? identityOfPurl(purl) : null
    if (identity === null || !wanted.has(repository)) {
      return []
    }
    return [
      {
        at: string(row.get('reference')),
        identity,
        kind: 'image',
        path: string(row.get('service')),
        repository,
        scope: null,
      },
    ]
  })
}

/** Searches the stored inventories of `repositories` for a query such as `lodash@^4.17`. */
async function searchInventories(
  database: Database,
  repositories: readonly string[],
  text: string,
): Promise<SearchResult> {
  const query = parseQuery(text)
  const pattern = likePattern(query.name)
  const candidates = [
    ...(await lockfileCandidates(database, repositories, pattern)),
    ...(await imageCandidates(database, repositories, pattern)),
  ]
  const { kept, skipped } = filterCandidates(query, candidates)
  const indexes = new Map<string, Map<string, string[]>>()
  const matching = new Set(kept.map((candidate) => candidate.repository))
  await Promise.all(
    [...matching].map(async (repository) => {
      indexes.set(repository, await advisoryIndex(database, repository))
    }),
  )
  const hits = hitsOf(kept, ({ repository, identity }) => {
    const key = `${packageKey(identity)}\u0000${normalizedVersion(identity.ecosystem, identity.version)}`
    return indexes.get(repository)?.get(key) ?? []
  })
  return { hits, query, skipped }
}

export { searchInventories }
export { parseQuery, RANGE_ECOSYSTEMS, SearchError } from './inventory-query.ts'
export type { SearchHit, SearchQuery, SearchResult } from './inventory-query.ts'
