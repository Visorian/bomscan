import { createHash } from 'node:crypto'
import { resolve } from 'node:path'

import { inventory } from '../../browser/loader/scan.ts'
import type { ImageInput, PackageIdentity } from '../../packages/matching/src/index.ts'
import { normalizeSbomForOsv } from '../../packages/matching/src/index.ts'
import { recordedAdvisories, writeAdvisoryDatabase } from '../../server/osv-offline.ts'
import { matchFiles, provideOsvScanner } from '../../server/osv-scanner.ts'
import { array, fields, string } from '../../shared/json.ts'
import { coordinates } from './comparison.ts'

export async function scan(
  sboms: unknown[],
  database: string,
): Promise<{ osv: unknown; images: ImageInput[]; packages: PackageIdentity[] }> {
  const packages = new Map(
    sboms.flatMap((sbom) =>
      inventory(sbom).packages.map((pkg) => [coordinates(pkg), pkg] as const),
    ),
  )
  if (packages.size === 0) {
    throw new Error('Empty matchable inventory')
  }
  const { records, ecosystems } = await recordedAdvisories()
  // Positive controls also test the matching path for packages absent from the fixture.
  for (const [key, pkg] of packages) {
    records.push({
      id: `TEST-${createHash('sha256').update(key).digest('hex')}`,
      modified: '2026-01-01T00:00:00Z',
      summary: 'Offline parity test',
      affected: [
        { package: { ecosystem: pkg.ecosystem, name: pkg.name }, versions: [pkg.version] },
      ],
    })
  }
  await writeAdvisoryDatabase(database, records, [...ecosystems, 'PyPI'])
  const scanner = await provideOsvScanner(resolve('.data/tools'))
  const images = sboms.map((sbom, i) => ({
    path: `${String(i)}.cdx.json`,
    service: String(i),
    sbom,
  }))
  const osv = await matchFiles(
    { ...scanner, advisoryDatabase: database },
    images.map(({ path, sbom }) => ({ path, content: JSON.stringify(normalizeSbomForOsv(sbom)) })),
  )
  return { osv, images, packages: [...packages.values()] }
}

export async function replay(
  sboms: unknown[],
  database: string,
): Promise<Record<string, unknown[]>> {
  const { osv } = await scan(sboms, database)
  const hits = new Map<string, unknown[]>()
  for (const result of array(fields(osv).get('results'))) {
    for (const entry of array(fields(result).get('packages') ?? [])) {
      const pkg = fields(fields(entry).get('package'))
      const vulns = array(fields(entry).get('vulnerabilities') ?? [])
      if (vulns.length > 0) {
        hits.set(
          coordinates({
            name: string(pkg.get('name')),
            ecosystem: string(pkg.get('ecosystem')),
            version: string(pkg.get('version')),
          }),
          vulns,
        )
      }
    }
  }
  return Object.fromEntries(hits)
}
