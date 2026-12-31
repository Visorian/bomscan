import { nodeRuntimeVersion } from '../packages/matching/src/package-identity.ts'
/*
 * Finds the newest `bomscan-sboms.json` artifact a repository's default branch published, and
 * reads it.
 */
import { coverageOf } from '../shared/coverage.ts'
import type { Coverage } from '../shared/coverage.ts'
import { array, fields, number, parse, string, timestamp } from '../shared/json.ts'
import { sbomSource } from '../shared/sbom-source.ts'
import type { InventorySource } from '../shared/sbom-source.ts'
import type { GitHub } from './github.ts'
import { buildOf, time } from './scanned-build.ts'
import type { ScanBuild } from './scanned-build.ts'

const SBOMS = 'bomscan-sboms.json'
/** Not an artifact: SBOMs bomscan computed itself with the native engine, for a repository without one. */
const COMPUTED = 'bomscan-engine'
/** External SBOMs imported directly from local files or OCI registries. */
const IMPORTED = 'imported'
const PAGE_SIZE = 100
const DOWNLOAD_LIMIT = 67_108_864
// Package types OSV-Scanner matches; a component with another purl, or none, has no matching identity.
const MATCHED_TYPES = new Set([
  'apk',
  'bitnami',
  'cargo',
  'cocoapods',
  'composer',
  'conan',
  'cran',
  'deb',
  'gem',
  'golang',
  'hackage',
  'hex',
  'maven',
  'npm',
  'nuget',
  'pub',
  'pypi',
  'rpm',
  'swift',
])
const PURL = /^pkg:(?<type>[a-z][a-z0-9.+-]*)\/(?<path>[^?#]+)/u

/** Where a stored inventory came from: CI's artifact, bomscan's computation, or a direct import. */
type Contract = typeof SBOMS | typeof COMPUTED | typeof IMPORTED

/** An artifact on the default branch, as the artifact list names it. */
interface Artifact {
  readonly id: number
  readonly createdAt: number
}

/** What the artifact list holds of one name for a branch. */
interface Listed {
  /** The newest unexpired artifact, or null. */
  readonly current: Artifact | null
  /** Whether the branch has expired artifacts of this name. */
  readonly expired: boolean
}

/** One SBOM component. */
interface Component {
  readonly type: string
  readonly name: string
  readonly version: string | null
  readonly purl: string | null
  /** The identity packages are deduplicated and matched by; null when it has none OSV can match. */
  readonly package: string | null
  /** Where the SBOM says the component was found: `syft:package:foundBy`, `syft:location:*`, occurrences. */
  readonly origin: readonly (readonly [string, string])[]
}

/** The unkernel guest an image's SBOM was computed in: the SDK, its kernel and the distro image. */
interface GuestRuntime {
  readonly name: 'unkernel'
  readonly sdk: { readonly version: string }
  readonly kernel: { readonly sha256: string }
  readonly distro: { readonly image: string; readonly sha256: string }
}

/**
 * How bomscan computed an image's SBOM: the approach and its tools, and the inputs of the build.
 * The filesystem digest fingerprints the reconstructed filesystem; it is no registry digest.
 */
interface ComputedProvenance {
  readonly approach: 'bomscan-engine native build' | 'bomscan-engine unkernel build'
  /** The guest an unkernel build ran in, omitted for native builds. */
  readonly runtime?: GuestRuntime
  readonly engine: { readonly version: string; readonly sha256: string }
  /** The verified Syft available for fallback during the build, when installed. */
  readonly syft?: { readonly version: string; readonly sha256: string }
  readonly commit: string
  /** The tags that pointed at the commit and were fetched with it. */
  readonly tags: readonly string[]
  /** The build context, relative to the repository root; `.` for the root. */
  readonly context: string
  readonly dockerfile: string
  /** The stage built; null for the Dockerfile's final stage. */
  readonly target: string | null
  readonly platform: string
  readonly filesystemDigest: string
  /** Logical Go proxy dependency cache config applied during build; null or omitted when off. */
  readonly depCacheGoproxy?: { readonly scope: string; readonly upstream: string } | null
  /** The same for the crates.io dependency cache. */
  readonly depCacheCrates?: { readonly scope: string; readonly upstream: string } | null
  /** The engine's receipt as it wrote it. */
  readonly receipt: unknown
}

/** One image of a build, with the components of its SBOM. */
interface InventoryImage {
  readonly service: string
  readonly reference: string
  readonly digest: string | null
  /**
   * How the SBOM was made: a verified attestation, syft, a direct OCI artifact, a local file, or
   * bomscan's own engine.
   */
  readonly source: InventorySource
  /** How bomscan computed it, for the engine's SBOMs; null for CI's. */
  readonly provenance: ComputedProvenance | null
  /** Whether the SBOM is complete; null when its bundle or receipt doesn't say. */
  readonly coverage: Coverage | null
  /** The image's CycloneDX document as the artifact embedded it. */
  readonly sbom: unknown
  readonly components: readonly Component[]
}

/** What one artifact says the default branch's newest build ships. */
interface ImageInventory {
  readonly contract: Contract
  /** The artifact it was read from; null for a computed inventory. */
  readonly artifactId: number | null
  readonly scannedAt: number
  readonly build: ScanBuild | null
  readonly images: readonly InventoryImage[]
}

/** Whether a listed artifact's run is in the repository itself, not in a fork, and on `branch`. */
function onOwnBranch(artifact: ReadonlyMap<string, unknown>, branch: string): boolean {
  const value = artifact.get('workflow_run')
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false
  }
  const run = fields(value)
  const repositoryId = run.get('repository_id')
  // A fork's pull request runs in the repository too, with the fork's branch name as head_branch.
  return (
    run.get('head_branch') === branch &&
    typeof repositoryId === 'number' &&
    run.get('head_repository_id') === repositoryId
  )
}

/**
 * The newest unexpired artifact named `name` from a run of `branch` in the repository itself,
 * reading pages until one appears. A fork's pull request from a branch of the same name is no
 * build of that branch, so its artifacts are skipped.
 */
async function newestOnBranch(
  github: GitHub,
  repository: string,
  name: string,
  branch: string,
  pageSize = PAGE_SIZE,
): Promise<Listed> {
  // GitHub's next-page links name the repository by ID, so an App reads them as its owner.
  const owner = repository.slice(0, repository.indexOf('/'))
  const read = async (path: string, expired: boolean): Promise<Listed> => {
    const page = await github.get(path, owner)
    const onBranch = array(fields(page.data).get('artifacts'))
      .map((value) => fields(value))
      .filter((artifact) => artifact.get('name') === name && onOwnBranch(artifact, branch))
    const live = onBranch
      .filter((artifact) => artifact.get('expired') === false)
      .map((artifact) => ({
        createdAt: timestamp(artifact.get('created_at')),
        id: number(artifact.get('id')),
      }))
      .toSorted((left, right) => right.createdAt - left.createdAt || right.id - left.id)
    const anyExpired = expired || onBranch.some((artifact) => artifact.get('expired') !== false)
    const [current] = live
    // GitHub lists the newest artifacts first, so a page with one on the branch holds the newest.
    if (current !== undefined || page.next === null) {
      return { current: current ?? null, expired: anyExpired }
    }
    return await read(page.next, anyExpired)
  }
  return await read(
    `/repos/${repository}/actions/artifacts?name=${encodeURIComponent(name)}&per_page=${pageSize}`,
    false,
  )
}

async function download(github: GitHub, repository: string, artifact: Artifact): Promise<unknown> {
  const body = await github.download(
    `/repos/${repository}/actions/artifacts/${artifact.id}/zip`,
    DOWNLOAD_LIMIT,
  )
  return parse(body.toString('utf8'))
}

function optionalString(value: unknown): string | null {
  return typeof value === 'string' && value !== '' ? value : null
}

/** The purl a component can be matched by: one OSV-Scanner or the Node.js runtime matcher covers. */
function matchable(purl: string | null): boolean {
  if (purl === null) {
    return false
  }
  if (nodeRuntimeVersion(purl) !== null) {
    return true
  }
  const parts = PURL.exec(purl)?.groups
  const path = parts?.['path'] ?? ''
  const at = path.lastIndexOf('@')
  return (
    MATCHED_TYPES.has(parts?.['type'] ?? '') && at > path.lastIndexOf('/') && at < path.length - 1
  )
}

function origin(component: ReadonlyMap<string, unknown>): (readonly [string, string])[] {
  const properties = Array.isArray(component.get('properties'))
    ? array(component.get('properties')).map((value) => fields(value))
    : []
  const fromProperties = properties.flatMap((property) => {
    const name = property.get('name')
    const value = property.get('value')
    return typeof name === 'string' &&
      typeof value === 'string' &&
      (name === 'syft:package:foundBy' || name.startsWith('syft:location:'))
      ? [[name, value] as const]
      : []
  })
  const evidence = component.get('evidence')
  const occurrences =
    typeof evidence === 'object' && evidence !== null && !Array.isArray(evidence)
      ? fields(evidence).get('occurrences')
      : undefined
  const fromEvidence = (Array.isArray(occurrences) ? occurrences : []).flatMap((value) => {
    const found = fields(value).get('location')
    return typeof found === 'string' ? [['occurrence', found] as const] : []
  })
  return [...fromProperties, ...fromEvidence]
}

/** Every component of a CycloneDX document, nested ones after their parent. */
function components(value: unknown): Component[] {
  const entries = Array.isArray(value) ? value : []
  return entries.flatMap((entry) => {
    const component = fields(entry)
    const purl = optionalString(component.get('purl'))
    const read: Component = {
      name: string(component.get('name')),
      origin: origin(component),
      package: matchable(purl) ? purl : null,
      purl,
      type: string(component.get('type')),
      version: optionalString(component.get('version')),
    }
    return [read].concat(components(component.get('components')))
  })
}

/** An image's embedded SBOM as a reader of `bomscan.sboms/v1` keeps it, with its components. */
interface SbomDocument {
  readonly document: unknown
  readonly components: readonly Component[]
}

/**
 * How a caller reads a `bomscan.sboms/v1` bundle. Each option is a point where CI's artifact and an
 * import differ.
 */
interface SbomsOptions {
  /**
   * The source of an image that names none: CI's action names one for every image, so an artifact's
   * `syft` only covers a hand-made one, while an import's image defaults to how the bundle arrived,
   * `file` or `oci`.
   */
  readonly defaultSource: InventorySource
  /**
   * Reads an image's `sbom` and throws for one the caller rejects: the dashboard shows an artifact's
   * CycloneDX document as published, while an import normalizes whatever SBOM it was given.
   */
  readonly document: (sbom: unknown) => SbomDocument
  /**
   * The error a bundle that breaks the format throws: an artifact's names the artifact when it is
   * read, an import's answers the request with 400.
   */
  readonly invalid: (message: string) => Error
}

function isObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function sbomsImage(value: unknown, index: number, options: SbomsOptions): InventoryImage {
  if (!isObject(value)) {
    throw options.invalid(`Bundle image ${String(index)} must be an object.`)
  }
  const image = fields(value)
  const service = image.get('service')
  if (typeof service !== 'string' || service === '') {
    throw options.invalid(`Bundle image ${String(index)} is missing a service name.`)
  }
  const reference = image.get('reference')
  if (typeof reference !== 'string' || reference === '') {
    throw options.invalid(`Bundle image "${service}" is missing a reference.`)
  }
  const { components: read, document } = options.document(image.get('sbom'))
  let coverage: Coverage | null
  try {
    coverage = coverageOf(image.get('coverage'))
  } catch (error) {
    throw options.invalid(
      `Bundle image "${service}" has invalid coverage. ${error instanceof Error ? error.message : String(error)}`,
    )
  }
  return {
    components: read,
    coverage,
    digest: optionalString(image.get('digest')),
    provenance: null,
    reference,
    sbom: document,
    service,
    source: sbomSource(image.get('source'), options.defaultSource),
  }
}

/**
 * Reads a `bomscan.sboms/v1` bundle, CI's artifact or an imported one, into its images and the time
 * it was scanned, null when that is missing or no timestamp. docs/image-sbom-action.md describes
 * the format.
 */
function parseSboms(
  value: unknown,
  options: SbomsOptions,
): { readonly images: InventoryImage[]; readonly scannedAt: number | null } {
  if (!isObject(value) || fields(value).get('schema') !== 'bomscan.sboms/v1') {
    throw options.invalid('The document is not a bomscan.sboms/v1 bundle.')
  }
  const file = fields(value)
  const images = file.get('images')
  if (!Array.isArray(images) || images.length === 0) {
    throw options.invalid('bomscan.sboms/v1 bundle must contain a non-empty images array.')
  }
  return {
    images: images.map((image, index) => sbomsImage(image, index, options)),
    scannedAt: time(file.get('scannedAt')),
  }
}

/** An image's SBOM as CI's artifact embeds it, which must be a CycloneDX document. */
function publishedSbom(sbom: unknown): SbomDocument {
  const document = fields(sbom)
  if (document.get('bomFormat') !== 'CycloneDX') {
    throw new TypeError('An image of bomscan-sboms.json embeds no CycloneDX document.')
  }
  return { components: components(document.get('components')), document: sbom }
}

/** Reads CI's `bomscan-sboms.json` artifact. */
function parseArtifact(repository: string, artifactId: number, value: unknown): ImageInventory {
  const { images, scannedAt } = parseSboms(value, {
    defaultSource: 'syft',
    document: publishedSbom,
    invalid: (message) => new TypeError(message),
  })
  const file = fields(value)
  return {
    artifactId,
    build: buildOf(file.get('build'), repository),
    contract: SBOMS,
    images,
    // Null only for a value `timestamp` rejects, which then throws the error it always threw.
    scannedAt: scannedAt ?? timestamp(file.get('scannedAt')),
  }
}

/** Downloads and reads an artifact; a file that breaks its contract fails naming the artifact. */
async function readArtifact(
  github: GitHub,
  repository: string,
  artifact: Artifact,
): Promise<ImageInventory> {
  const value = await download(github, repository, artifact)
  try {
    return parseArtifact(repository, artifact.id, value)
  } catch (error) {
    throw new Error(
      `artifact ${artifact.id} breaks the ${SBOMS} contract: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    )
  }
}

export {
  COMPUTED,
  components,
  IMPORTED,
  newestOnBranch,
  parseArtifact,
  parseSboms,
  readArtifact,
  SBOMS,
}
export type {
  Artifact,
  Component,
  ComputedProvenance,
  GuestRuntime,
  Contract,
  ImageInventory,
  InventoryImage,
}
