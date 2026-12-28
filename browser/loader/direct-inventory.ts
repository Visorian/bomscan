import { isOsEcosystem } from '../../packages/matching/src/package-identity.ts'
import { filterCandidates, hitsOf, parseQuery } from '../../server/inventory-query.ts'
import type { Candidate, SearchResult } from '../../server/inventory-query.ts'
import type {
  InventoryPackage,
  Origin,
  RepositoryInventory,
  ServiceComparison,
} from '../../server/inventory.ts'
import type { FeedRepository } from '../../shared/findings-model.ts'
import type { Match } from './scan.ts'

const order = new Intl.Collator('en')

interface BrowserRecord {
  readonly repository: FeedRepository
  readonly matches: readonly Match[]
}

interface BrowserCandidate extends Candidate {
  readonly identity: Match
}

/** Use the inventory before filtering out packages without advisories. */
function candidates({ repository, matches }: BrowserRecord): BrowserCandidate[] {
  const references = new Map(repository.images.map((image) => [image.service, image.reference]))
  return matches.flatMap((identity) =>
    (identity.locations ?? []).map(({ kind, path, scope }) => ({
      at: kind === 'image' ? (references.get(path) ?? null) : null,
      identity,
      kind,
      path,
      repository: repository.repository,
      scope,
    })),
  )
}

function directSearch(records: readonly BrowserRecord[], text: string): SearchResult {
  const query = parseQuery(text)
  const { kept, skipped } = filterCandidates(
    query,
    records.flatMap((record) => candidates(record)),
  )
  return { hits: hitsOf(kept, ({ identity }) => identity.advisories), query, skipped }
}

/** Imported files have no associated build commit or repository workspace. */
function importedServices(record: BrowserRecord): ServiceComparison[] {
  if (record.repository.images.length === 0) {
    return []
  }
  const packages = new Map<string, Map<Origin, InventoryPackage[]>>()
  const entries = candidates(record)
  const images = entries.filter((entry) => entry.kind === 'image')
  for (const hit of hitsOf(images, ({ identity }) => identity.advisories)) {
    const groups = packages.get(hit.path) ?? new Map<Origin, InventoryPackage[]>()
    const origin = isOsEcosystem(hit.ecosystem) ? 'os' : 'unknown'
    const group = groups.get(origin) ?? []
    group.push({
      ecosystem: hit.ecosystem,
      name: hit.name,
      versions: hit.versions.map(({ version, advisories }) => ({ version, advisories })),
      paths: [],
    })
    groups.set(origin, group)
    packages.set(hit.path, groups)
  }

  const lockfiles = record.repository.lockfiles.lockfiles.map(({ path }) => ({
    path,
    at: 'build' as const,
    commit: null,
    reason: null,
  }))
  const declared = entries.filter(
    ({ kind, identity }) =>
      kind === 'lockfile' &&
      identity.locations?.some((location) => location.kind === 'image') !== true,
  )
  const declaredOnly = hitsOf(declared, ({ identity }) => identity.advisories).map((hit) => ({
    name: hit.name,
    ecosystem: hit.ecosystem,
    versions: hit.versions.map(({ version, advisories }) => ({ version, advisories })),
    paths: [hit.path],
  }))
  const drift = {
    entries: [],
    reason:
      lockfiles.length > 0
        ? 'This snapshot has no branch comparison.'
        : 'No lockfile is linked to this import.',
    status: 'unknown',
  } as const
  return record.repository.images.map((image, index) => ({
    ...(image.artifact ? { artifact: image.artifact } : {}),
    service: image.service,
    reference: image.reference,
    digest: null,
    computed: null,
    // Scans saved by earlier versions have no coverage.
    coverage: image.coverage ?? null,
    mapping: { effective: null, label: 'No workspace', source: 'none' },
    lockfiles,
    counts: { components: image.components, own: 0, withoutIdentity: image.unmatched },
    undeclared: [...(packages.get(image.service) ?? [])].map(([origin, items]) => ({
      origin,
      packages: items.toSorted((a, b) => order.compare(a.name, b.name)),
    })),
    // The lockfile describes the build as a whole. List its packages once.
    declaredOnly: index === 0 ? declaredOnly : [],
    drift: { branch: drift, image: drift },
  }))
}

const imageStates = { read: 'current', stale: 'stale', none: 'missing' } as const

function directInventory(records: readonly BrowserRecord[]): RepositoryInventory[] {
  return records.map((record) => {
    const { repository } = record
    return {
      repository: repository.repository,
      images: {
        contract: repository.contract,
        error: repository.imageError,
        position: repository.position,
        scannedAt: repository.scannedAt,
        state: imageStates[repository.imageState],
      },
      lockfiles: repository.lockfiles,
      build: { commit: null, problem: null },
      candidates: [],
      services: importedServices(record),
    }
  })
}

export { directInventory, directSearch }
export type { BrowserRecord }
