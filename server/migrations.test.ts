import { execFileSync } from 'node:child_process'
import { rm } from 'node:fs/promises'
import { join } from 'node:path'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { array, fields, string } from '../shared/json.ts'
import { openDatabase } from './database.ts'
import { findingsFeed } from './findings-feed.ts'
import { repositoryFindings } from './findings.ts'
import { imageInventory } from './image-inventory.ts'
import { listImportedTargets } from './import-targets.ts'
import { migrations } from './migrations.ts'

let directory = ''

beforeEach(() => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-schema-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
})

afterEach(async () => {
  await rm(directory, { force: true, recursive: true })
})

/*
 * Released migrations never change: a fresh database must get the schema every existing database
 * already has. A new migration updates the snapshot with `vitest run -u`.
 */
it('creates the released schema in a fresh database', async () => {
  const database = await openDatabase(join(directory, 'bomscan.db'))
  try {
    const rows: unknown = await database.all(
      'SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name',
    )
    const schema = array(rows)
      .map((row) => {
        const data = fields(row)
        const sql = data.get('sql')
        return sql === null
          ? `-- ${string(data.get('type'))} ${string(data.get('name'))} on ${string(data.get('tbl_name'))}`
          : `${string(sql)};`
      })
      .join('\n\n')
    await expect(`${schema}\n`).toMatchFileSnapshot('fixtures/schema.sql')
  } finally {
    await database.close()
  }
})

/** The rows a table holds for `repository` (or for the imported target it names), in a fixed order. */
async function rowsOf(
  database: Awaited<ReturnType<typeof openDatabase>>,
  table: string,
  repository: string,
): Promise<unknown> {
  const column = table === 'imported_targets' ? "'import:' || name" : 'repository'
  return await database.all(
    `SELECT * FROM ${table} WHERE ${column} = ? ORDER BY 1, 2, 3`,
    repository,
  )
}

const INVENTORY_TABLES = [
  'image_inventories',
  'image_sboms',
  'image_components',
  'findings',
  'finding_locations',
  'matches',
  'image_reads',
  'imported_targets',
]

/** The expected rows after migration 13 drops retired columns, 14 adds peers and 16 coverage. */
function withoutDropped(table: string, rows: unknown): Record<string, unknown>[] {
  // Findings keep their `ecosystem`; only the components lose it.
  const dropped = new Set(
    table === 'image_components'
      ? ['ecosystem', 'osv', 'scan', 'scan_file']
      : ['osv', 'scan', 'scan_file'],
  )
  return array(rows).map((row) => {
    const kept = Object.fromEntries([...fields(row)].filter(([column]) => !dropped.has(column)))
    if (table === 'finding_locations') {
      kept['peer'] = 0
    }
    if (table === 'image_sboms') {
      kept['coverage'] = null
    }
    return kept
  })
}

/** Every inventory table's rows of `repository`, by table, without the columns migration 13 drops. */
async function inventoryRows(
  database: Awaited<ReturnType<typeof openDatabase>>,
  repository: string,
): Promise<Map<string, Record<string, unknown>[]>> {
  return new Map(
    await Promise.all(
      INVENTORY_TABLES.map(
        async (table) =>
          [table, withoutDropped(table, await rowsOf(database, table, repository))] as const,
      ),
    ),
  )
}

/** A finding of one origin at an image, with its location, as a v12 build stored it. */
const finding = (repository: string, origin: string, service: string) => [
  {
    args: [repository, origin, 'GHSA-1', 'npm', 'demo', '1.0.0', 'pkg:npm/demo@1.0.0'],
    sql: `INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, '["GHSA-1"]', '[]', 'high', 'demo', '["1.0.1"]', '1.0.1', NULL)`,
  },
  {
    args: [repository, origin, 'GHSA-1', 'npm', 'demo', '1.0.0', service],
    sql: "INSERT INTO finding_locations VALUES (?, ?, ?, ?, ?, ?, 'image', ?, NULL)",
  },
]
/** An inventory of one image with one component, its match and its read, as v12 stored it. */
const inventory = (
  repository: string,
  contract: string,
  osv: string | null,
  image: { service: string; source: string; sbom: string | null; scanFile: string | null },
) => [
  {
    args: [repository, contract, contract === 'imported' ? null : 7, osv],
    sql: "INSERT INTO image_inventories VALUES (?, 'main', ?, ?, 1700000000000, NULL, NULL, ?)",
  },
  {
    args: [repository, image.service, image.source, image.sbom, image.scanFile],
    sql: "INSERT INTO image_sboms VALUES (?, ?, 'registry.example/app:1', NULL, ?, ?, ?, NULL, NULL)",
  },
  {
    args: [repository, image.service],
    sql: "INSERT INTO image_components VALUES (?, ?, 0, 'library', 'demo', '1.0.0', 'pkg:npm/demo@1.0.0', NULL, 'pkg:npm/demo@1.0.0', '[]')",
  },
  {
    args: [repository],
    sql: "INSERT INTO matches VALUES (?, 1700000000000, 1700000000000, '2.3.5', NULL, NULL)",
  },
  { args: [repository], sql: 'INSERT INTO image_reads VALUES (?, 1700000000000, NULL)' },
]

/*
 * A database as a v12 build left it: an inventory of the retired scan contract and an imported
 * target read from one, each with findings matched and imported from its `osv` block, beside a
 * bomscan-sboms.json inventory and a CycloneDX import. The retired artifact's own name doesn't
 * matter, since every contract but the three left is retired.
 */
it('deletes the inventories of the retired scan contract and keeps every other one', async () => {
  const filename = join(directory, 'bomscan.db')
  const released = await openDatabase(
    filename,
    migrations.filter((migration) => migration.version <= 12),
  )
  const osv = '{"results":[{"packages":[],"source":{"path":"/tmp/node.cdx.json","type":"sbom"}}]}'
  const sbom = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
  await released.batch(
    [
      ...inventory('acme/retired', 'retired-scan.json', osv, {
        sbom: null,
        scanFile: 'node.cdx.json',
        service: 'node',
        source: 'scan',
      }),
      ...finding('acme/retired', 'match', 'node'),
      ...finding('acme/retired', 'import', 'node'),
      ...inventory('import:old-scan', 'imported', osv, {
        sbom: null,
        scanFile: 'node.cdx.json',
        service: 'node',
        source: 'scan',
      }),
      ...finding('import:old-scan', 'import', 'node'),
      {
        args: ['old-scan'],
        sql: "INSERT INTO imported_targets VALUES (?, 'local', 1700000000000, '{}')",
      },
      ...inventory('acme/current', 'bomscan-sboms.json', null, {
        sbom,
        scanFile: null,
        service: 'api',
        source: 'syft',
      }),
      ...finding('acme/current', 'match', 'api'),
      ...inventory('import:kept', 'imported', null, {
        sbom,
        scanFile: null,
        service: 'web',
        source: 'file',
      }),
      ...finding('import:kept', 'match', 'web'),
      {
        args: ['kept'],
        sql: "INSERT INTO imported_targets VALUES (?, 'local', 1700000000000, '{}')",
      },
    ],
    'immediate',
  )
  const kept = ['acme/current', 'import:kept']
  const before = await Promise.all(
    kept.flatMap((repository) =>
      INVENTORY_TABLES.map(async (table) =>
        withoutDropped(table, await rowsOf(released, table, repository)),
      ),
    ),
  )
  await released.close()

  const database = await openDatabase(filename)
  try {
    const retired = await Promise.all(
      ['acme/retired', 'import:old-scan'].flatMap((repository) =>
        INVENTORY_TABLES.map(async (table) => [table, await rowsOf(database, table, repository)]),
      ),
    )
    expect(retired.filter(([, rows]) => array(rows).length > 0)).toStrictEqual([])
    const after = await Promise.all(
      kept.flatMap((repository) =>
        INVENTORY_TABLES.map(async (table) => await rowsOf(database, table, repository)),
      ),
    )
    expect(after).toStrictEqual(before)
    await expect(imageInventory(database, 'acme/current')).resolves.toMatchObject({
      inventory: { contract: 'bomscan-sboms.json', images: [{ service: 'api', source: 'syft' }] },
    })
    expect(
      (await repositoryFindings(database, 'acme/current')).findings.map((found) => found.advisory),
    ).toStrictEqual(['GHSA-1'])
  } finally {
    await database.close()
  }
})

/*
 * A target a v12 build imported from a CycloneDX file and an old scan together: both images, the
 * findings matched for each and the one imported from the scan's `osv` block, which the
 * inventory row carries.
 */
it('keeps the other images of an imported target that mixed an old scan in', async () => {
  const filename = join(directory, 'bomscan.db')
  const released = await openDatabase(
    filename,
    migrations.filter((migration) => migration.version <= 12),
  )
  const osv =
    '{"results":[{"packages":[],"source":{"path":"/tmp/old-node.cdx.json","type":"sbom"}}]}'
  const sbom = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
  await released.batch(
    [
      ...inventory('import:mixed', 'imported', osv, {
        sbom,
        scanFile: null,
        service: 'modern-go',
        source: 'file',
      }),
      {
        args: ['import:mixed'],
        sql: "INSERT INTO image_sboms VALUES (?, 'old-node', 'node:1', NULL, 'scan', NULL, 'old-node.cdx.json', '{}', NULL)",
      },
      {
        args: ['import:mixed'],
        sql: "INSERT INTO image_components VALUES (?, 'old-node', 0, 'library', 'left-pad', '1.0.0', 'pkg:npm/left-pad@1.0.0', 'npm', 'pkg:npm/left-pad@1.0.0', '[]')",
      },
      ...finding('import:mixed', 'match', 'modern-go'),
      ...finding('import:mixed', 'import', 'old-node'),
      {
        args: ['mixed'],
        sql: `INSERT INTO imported_targets VALUES (?, 'local', 1700000000000,
          '{"importId":"a","scanMissing":false,"sources":["file","scan"],"verified":false}')`,
      },
    ],
    'immediate',
  )
  const before = await inventoryRows(released, 'import:mixed')
  await released.close()
  const kept = (table: string) =>
    (before.get(table) ?? []).filter((row) => row['service'] !== 'old-node')

  const database = await openDatabase(filename)
  try {
    const after = new Map(
      await Promise.all(
        INVENTORY_TABLES.map(
          async (table) => [table, await rowsOf(database, table, 'import:mixed')] as const,
        ),
      ),
    )
    expect(Object.fromEntries(after)).toStrictEqual({
      finding_locations: [],
      findings: [],
      image_components: kept('image_components'),
      image_inventories: kept('image_inventories'),
      image_reads: kept('image_reads'),
      image_sboms: kept('image_sboms'),
      imported_targets: kept('imported_targets').map((row) =>
        Object.assign(row, {
          metadata: '{"importId":"a","scanMissing":false,"sources":["file"],"verified":false}',
        }),
      ),
      matches: [],
    })
    expect(
      [
        'image_inventories',
        'image_sboms',
        'image_components',
        'image_reads',
        'imported_targets',
      ].map((table) => array(after.get(table)).length),
    ).toStrictEqual([1, 1, 1, 1, 1])
    await expect(imageInventory(database, 'import:mixed')).resolves.toMatchObject({
      inventory: { contract: 'imported', images: [{ service: 'modern-go', source: 'file' }] },
    })
    await expect(listImportedTargets(database)).resolves.toMatchObject({
      targets: [
        {
          findings: 0,
          images: [{ service: 'modern-go', source: 'file' }],
          matchedAt: null,
          metadata: { sources: ['file'] },
          name: 'mixed',
        },
      ],
    })
    const feed = await findingsFeed(database, { owners: [], repositories: [] })
    expect(feed.findings).toStrictEqual([])
    expect(feed.repositories).toMatchObject([
      {
        imageState: 'read',
        images: [{ service: 'modern-go' }],
        matchError: null,
        matchedAt: null,
        repository: 'import:mixed',
      },
    ])
  } finally {
    await database.close()
  }
})

it('backfills image_components.package for stored pkg:generic/node SemVer components in migration 15', async () => {
  const filename = join(directory, 'bomscan.db')
  const released = await openDatabase(
    filename,
    migrations.filter((migration) => migration.version <= 14),
  )
  await released.batch(
    [
      {
        args: ['acme/node-app'],
        sql: "INSERT INTO image_inventories VALUES (?, 'main', 'bomscan-sboms.json', 1, 1700000000000, NULL, NULL)",
      },
      {
        args: ['acme/node-app'],
        sql: "INSERT INTO image_sboms VALUES (?, 'api', 'ghcr.io/acme/app:1', NULL, 'syft', '{}', NULL)",
      },
      {
        args: ['acme/node-app'],
        sql: "INSERT INTO image_components VALUES (?, 'api', 0, 'application', 'node', '26.15.0', 'pkg:generic/node@26.15.0', NULL, '[]')",
      },
      {
        args: ['acme/node-app'],
        sql: "INSERT INTO image_components VALUES (?, 'api', 1, 'application', 'node', 'not-semver', 'pkg:generic/node@not-semver', NULL, '[]')",
      },
      {
        args: ['acme/node-app'],
        sql: "INSERT INTO image_components VALUES (?, 'api', 2, 'application', 'bun', '1.4.5', 'pkg:generic/bun@1.4.5', NULL, '[]')",
      },
    ],
    'immediate',
  )
  await released.close()

  const database = await openDatabase(filename)
  try {
    const rows = array(await rowsOf(database, 'image_components', 'acme/node-app')).map((row) => {
      const data = fields(row)
      return [data.get('ordinal'), data.get('purl'), data.get('package')]
    })
    expect(rows).toStrictEqual([
      [0, 'pkg:generic/node@26.15.0', 'pkg:generic/node@26.15.0'],
      [1, 'pkg:generic/node@not-semver', null],
      [2, 'pkg:generic/bun@1.4.5', null],
    ])
  } finally {
    await database.close()
  }
})
