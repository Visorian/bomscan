/*
 * Each repository's shipped inventory: the images of the newest default branch build its CI
 * published, read from the artifact and kept in the database. A read that fails keeps the last
 * stored inventory and marks it stale, so a repository without a readable artifact never looks as
 * if it shipped nothing.
 */
import type { Database } from '@tursodatabase/database'

import { coverageOf } from '../shared/coverage.ts'
import type { Coverage } from '../shared/coverage.ts'
import { array, fields, nullable, number, parse, string } from '../shared/json.ts'
import { inventoryInserts } from './database.ts'
import { GitHubError } from './github.ts'
import type { GitHub } from './github.ts'
import { COMPUTED, IMPORTED, newestOnBranch, readArtifact, SBOMS } from './image-artifacts.ts'
import type {
  Artifact,
  Component,
  ComputedProvenance,
  Contract,
  GuestRuntime,
  ImageInventory,
} from './image-artifacts.ts'
import { buildOf, buildPosition, runUrlOf } from './scanned-build.ts'
import type { ScanBuild, ScannedBuild } from './scanned-build.ts'

const FORBIDDEN = 403
/** The tables a repository's stored inventory occupies; replacing or removing it clears them. */
const INVENTORY_TABLES = ['image_components', 'image_sboms', 'image_inventories']

/** A repository to read, on the default branch its CI publishes from. */
interface ImageTarget {
  readonly repository: string
  readonly branch: string
}

/** Counts for one image: every component, those without a matching identity, distinct packages. */
interface ImageCounts {
  readonly service: string
  readonly reference: string
  readonly digest: string | null
  readonly source: string
  readonly components: number
  readonly unmatched: number
  readonly packages: number
  /** How bomscan computed the image's SBOM; null for an SBOM CI published. */
  readonly computed: ComputedProvenance | null
  /** Whether the SBOM is complete; null for unknown. */
  readonly coverage: Coverage | null
}

/** What a repository's images ship, as far as bomscan could read it. */
interface ImageInventoryState {
  readonly repository: string
  /** When the last read finished, null before the first. */
  readonly checkedAt: number | null
  /** Why the last read failed, naming the repository; null when it succeeded. */
  readonly error: string | null
  /** The stored inventory is from an earlier read, because the last one failed. */
  readonly stale: boolean
  /** Null when no artifact was ever read: what the images ship is unknown, not empty. */
  readonly inventory: {
    readonly contract: Contract
    /** Null for an inventory bomscan computed. */
    readonly artifactId: number | null
    readonly branch: string
    readonly scannedAt: number
    readonly build: ScanBuild | null
    readonly position: ScannedBuild | null
    readonly images: readonly ImageCounts[]
    readonly components: number
    readonly packages: number
  } | null
}

/** The artifact the stored inventory came from, to tell whether a listed one is new. */
async function storedArtifact(
  database: Database,
  repository: string,
): Promise<{
  readonly id: number | null
  readonly contract: string
  readonly branch: string
  readonly build: ScanBuild | null
} | null> {
  const row: unknown = await database.get(
    'SELECT artifact_id, contract, branch, build FROM image_inventories WHERE repository = ?',
    repository,
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  const build = data.get('build')
  const id = data.get('artifact_id')
  return {
    branch: string(data.get('branch')),
    build: build === null ? null : buildOf(parse(string(build)), repository),
    contract: string(data.get('contract')),
    id: id === null ? null : number(id),
  }
}

function componentRows(
  repository: string,
  service: string,
  components: readonly Component[],
): { readonly sql: string; readonly args: unknown[] }[] {
  return inventoryInserts(
    'image_components',
    components.map((component, ordinal) => [
      repository,
      service,
      ordinal,
      component.type,
      component.name,
      component.version,
      component.purl,
      component.package,
      JSON.stringify(component.origin),
    ]),
  )
}

/** Replaces a repository's stored inventory with one read from a new artifact, in one transaction. */
async function saveInventory(
  database: Database,
  target: ImageTarget,
  inventory: ImageInventory,
): Promise<void> {
  const { repository } = target
  await database.batch(
    [
      ...INVENTORY_TABLES.map((table) => ({
        args: [repository],
        sql: `DELETE FROM ${table} WHERE repository = ?`,
      })),
      {
        args: [
          repository,
          target.branch,
          inventory.contract,
          inventory.artifactId,
          inventory.scannedAt,
          inventory.build === null ? null : JSON.stringify(inventory.build),
        ],
        sql: 'INSERT INTO image_inventories VALUES (?, ?, ?, ?, ?, ?, NULL)',
      },
      ...inventory.images.flatMap((image) => [
        {
          args: [
            repository,
            image.service,
            image.reference,
            image.digest,
            image.source,
            JSON.stringify(image.sbom),
            image.provenance === null ? null : JSON.stringify(image.provenance),
            image.coverage === null ? null : JSON.stringify(image.coverage),
          ],
          sql: 'INSERT INTO image_sboms VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        },
        ...componentRows(repository, image.service, image.components),
      ]),
    ],
    'immediate',
  )
}

/** The branch has no unexpired artifact. */
class MissingArtifact extends Error {
  public readonly expired: boolean

  public constructor(expired: boolean) {
    super('No image artifact.')
    this.name = 'MissingArtifact'
    this.expired = expired
  }
}

/** The error a failed read shows, naming the repository. */
function readError(target: ImageTarget, error: unknown): string {
  const { repository, branch } = target
  if (error instanceof MissingArtifact) {
    return error.expired
      ? `${repository}: the ${SBOMS} artifacts on ${branch} have expired, and no unexpired one is left`
      : `${repository}: no ${SBOMS} artifact on ${branch}`
  }
  if (error instanceof GitHubError && error.status === FORBIDDEN && !error.rateLimited) {
    return `${repository}: give the GitHub App or token read access to Actions to read its image artifacts`
  }
  return `${repository}: ${error instanceof Error ? error.message : String(error)}`
}

/**
 * How a read of a repository's image artifact ended: one was read, the branch has none and never
 * had one, or it can't be told, such as for expired artifacts or a failed read.
 */
type ArtifactOutcome = 'read' | 'none' | 'failed'

/**
 * Reads a repository's newest image artifact into the database, downloading it only when its ID
 * changed, and refreshes where its build stands on the branch. A failure keeps what was stored and
 * records the error.
 */
async function refreshImageInventory(
  database: Database,
  github: GitHub,
  target: ImageTarget,
  step?: (description: string) => void,
): Promise<ArtifactOutcome> {
  const { repository, branch } = target
  try {
    step?.(`Checking GitHub Actions for ${SBOMS}`)
    const { current: artifact, expired } = await newestOnBranch(github, repository, SBOMS, branch)
    if (artifact === null) {
      throw new MissingArtifact(expired)
    }
    const build = await currentBuild(database, github, target, artifact, step)
    const position = await buildPosition(github, repository, branch, build)
    await database.run(
      'UPDATE image_inventories SET position = ? WHERE repository = ?',
      position === null ? null : JSON.stringify(position),
      repository,
    )
    await saveImageRead(database, repository, null)
    return 'read'
  } catch (error) {
    await saveImageRead(database, repository, readError(target, error))
    return error instanceof MissingArtifact && !error.expired ? 'none' : 'failed'
  }
}

/** Records how the last read of a repository's images ended: null, or why it failed. */
async function saveImageRead(
  database: Database,
  repository: string,
  error: string | null,
): Promise<void> {
  await database.run(
    'INSERT OR REPLACE INTO image_reads VALUES (?, ?, ?)',
    repository,
    Date.now(),
    error,
  )
}

/** Removes a repository's stored image inventory, keeping the record of its last read. */
async function removeInventory(database: Database, repository: string): Promise<void> {
  await database.batch(
    INVENTORY_TABLES.map((table) => ({
      args: [repository],
      sql: `DELETE FROM ${table} WHERE repository = ?`,
    })),
    'immediate',
  )
}

/** Stores the artifact unless it is the one already stored; answers the build it names. */
async function currentBuild(
  database: Database,
  github: GitHub,
  target: ImageTarget,
  artifact: Artifact,
  step?: (description: string) => void,
): Promise<ScanBuild | null> {
  const stored = await storedArtifact(database, target.repository)
  if (
    stored !== null &&
    stored.id === artifact.id &&
    stored.contract === SBOMS &&
    stored.branch === target.branch
  ) {
    step?.(`Reusing GitHub Actions artifact #${artifact.id}`)
    return stored.build
  }
  step?.(`Downloading GitHub Actions artifact #${artifact.id}`)
  const inventory = await readArtifact(github, target.repository, artifact)
  await saveInventory(database, target, inventory)
  return inventory.build
}

/** Reads every repository's image artifact, one at a time so downloads stay bounded. */
async function refreshImageInventories(
  database: Database,
  github: GitHub,
  targets: readonly ImageTarget[],
): Promise<void> {
  const [target, ...rest] = targets
  if (target === undefined) {
    return
  }
  await refreshImageInventory(database, github, target)
  await refreshImageInventories(database, github, rest)
}

/** A stored computation's provenance, as `saveInventory` wrote it. */
function guestRuntimeOf(value: unknown): GuestRuntime {
  const data = fields(value)
  const distro = fields(data.get('distro'))
  if (data.get('name') !== 'unkernel') {
    throw new TypeError('Unknown computed runtime.')
  }
  return {
    distro: { image: string(distro.get('image')), sha256: string(distro.get('sha256')) },
    kernel: { sha256: string(fields(data.get('kernel')).get('sha256')) },
    name: 'unkernel',
    sdk: { version: string(fields(data.get('sdk')).get('version')) },
  }
}

function provenanceOf(value: unknown): ComputedProvenance {
  const data = fields(value)
  const tool = (name: string): { readonly version: string; readonly sha256: string } => {
    const entry = fields(data.get(name))
    return { sha256: string(entry.get('sha256')), version: string(entry.get('version')) }
  }
  const target = data.get('target')
  const depCache = (name: string): { readonly scope: string; readonly upstream: string } | null => {
    const raw = data.get(name)
    if (raw === undefined || raw === null) {
      return null
    }
    const entry = fields(raw)
    return { scope: string(entry.get('scope')), upstream: string(entry.get('upstream')) }
  }
  const rawRuntime = data.get('runtime')
  const runtime =
    rawRuntime === undefined || rawRuntime === null ? null : guestRuntimeOf(rawRuntime)
  return {
    approach: runtime === null ? 'bomscan-engine native build' : 'bomscan-engine unkernel build',
    commit: string(data.get('commit')),
    context: string(data.get('context')),
    depCacheCrates: depCache('depCacheCrates'),
    depCacheGoproxy: depCache('depCacheGoproxy'),
    dockerfile: string(data.get('dockerfile')),
    engine: tool('engine'),
    filesystemDigest: string(data.get('filesystemDigest')),
    platform: string(data.get('platform')),
    receipt: data.get('receipt'),
    ...(runtime === null ? {} : { runtime }),
    ...(data.has('syft') ? { syft: tool('syft') } : {}),
    tags: array(data.get('tags')).map((tag) => string(tag)),
    target: target === null ? null : string(target),
  }
}

async function imageCounts(database: Database, repository: string): Promise<ImageCounts[]> {
  const rows: unknown = await database.all(
    `SELECT s.service, s.reference, s.digest, s.source, s.provenance, s.coverage,
       count(c.ordinal) AS components,
       count(c.ordinal) - count(c.package) AS unmatched,
       count(DISTINCT c.package) AS packages
     FROM image_sboms s
     LEFT JOIN image_components c ON c.repository = s.repository AND c.service = s.service
     WHERE s.repository = ?
     GROUP BY s.service, s.reference, s.digest, s.source, s.provenance, s.coverage
     ORDER BY s.service`,
    repository,
  )
  return array(rows).map((value) => {
    const row = fields(value)
    const digest = row.get('digest')
    const provenance = row.get('provenance') ?? null
    return {
      components: number(row.get('components')),
      computed: provenance === null ? null : provenanceOf(parse(string(provenance))),
      coverage: nullable(row.get('coverage'), (coverage) => coverageOf(parse(string(coverage)))),
      digest: digest === null ? null : string(digest),
      packages: number(row.get('packages')),
      reference: string(row.get('reference')),
      service: string(row.get('service')),
      source: string(row.get('source')),
      unmatched: number(row.get('unmatched')),
    }
  })
}

async function inventoryOf(
  database: Database,
  repository: string,
): Promise<ImageInventoryState['inventory']> {
  const row: unknown = await database.get(
    `SELECT i.*,
       (SELECT count(*) FROM image_components c WHERE c.repository = i.repository) AS components,
       (SELECT count(DISTINCT package) FROM image_components c WHERE c.repository = i.repository) AS packages
     FROM image_inventories i WHERE repository = ?`,
    repository,
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  const build = data.get('build')
  const position = data.get('position')
  const artifactId = data.get('artifact_id')
  return {
    artifactId: artifactId === null ? null : number(artifactId),
    branch: string(data.get('branch')),
    build: build === null ? null : buildOf(parse(string(build)), repository),
    components: number(data.get('components')),
    contract: contractOf(data.get('contract')),
    images: await imageCounts(database, repository),
    packages: number(data.get('packages')),
    position: position === null ? null : positionOf(parse(string(position)), repository),
    scannedAt: number(data.get('scanned_at')),
  }
}

function contractOf(value: unknown): Contract {
  if (value === SBOMS || value === COMPUTED || value === IMPORTED) {
    return value
  }
  throw new TypeError('Unknown stored inventory contract.')
}

function newerOf(value: unknown): ScannedBuild['newer'] {
  if (value === null || value === 'none') {
    return value
  }
  const data = fields(value)
  return {
    builtAt: nullable(data.get('builtAt'), number),
    runUrl: string(data.get('runUrl')),
    sha: string(data.get('sha')),
  }
}

/** A stored build position; a run URL stored before it was checked is checked again. */
function positionOf(value: unknown, repository: string): ScannedBuild {
  const data = fields(value)
  return {
    behind: nullable(data.get('behind'), number),
    branch: string(data.get('branch')),
    committedAt: nullable(data.get('committedAt'), number),
    newer: newerOf(data.get('newer')),
    runUrl: runUrlOf(data.get('runUrl'), repository, null),
    sha: string(data.get('sha')),
  }
}

/** What each repository's images ship as stored, with the outcome of its last read. */
async function imageInventory(
  database: Database,
  repository: string,
): Promise<ImageInventoryState> {
  const read: unknown = await database.get(
    'SELECT checked_at, error FROM image_reads WHERE repository = ?',
    repository,
  )
  const outcome = read === undefined ? null : fields(read)
  const error = outcome?.get('error') ?? null
  const inventory = await inventoryOf(database, repository)
  return {
    checkedAt: outcome === null ? null : number(outcome.get('checked_at')),
    error: error === null ? null : string(error),
    inventory,
    repository,
    stale: inventory !== null && error !== null,
  }
}

/** The CycloneDX document stored for an image, as the artifact embedded it; null for none. */
async function storedSbom(
  database: Database,
  repository: string,
  service: string,
): Promise<unknown> {
  const row: unknown = await database.get(
    'SELECT sbom FROM image_sboms WHERE repository = ? AND service = ?',
    repository,
    service,
  )
  return row === undefined ? null : parse(string(fields(row).get('sbom')))
}

/** The components stored for an image, in the order the artifact listed them. */
async function storedComponents(
  database: Database,
  repository: string,
  service: string,
): Promise<Component[]> {
  const rows: unknown = await database.all(
    'SELECT * FROM image_components WHERE repository = ? AND service = ? ORDER BY ordinal',
    repository,
    service,
  )
  return array(rows).map((value) => {
    const row = fields(value)
    return {
      name: string(row.get('name')),
      origin: array(parse(string(row.get('origin')))).map((pair) => {
        const [name, found] = array(pair)
        return [string(name), string(found)] as const
      }),
      package: nullable(row.get('package'), string),
      purl: nullable(row.get('purl'), string),
      type: string(row.get('type')),
      version: nullable(row.get('version'), string),
    }
  })
}

export {
  componentRows,
  imageInventory,
  refreshImageInventories,
  refreshImageInventory,
  removeInventory,
  saveImageRead,
  saveInventory,
  storedArtifact,
  storedComponents,
  storedSbom,
}
export type { ArtifactOutcome, ImageCounts, ImageInventoryState }
