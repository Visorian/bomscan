/*
 * Per image service, what the image ships next to what the lockfile workspace that builds it
 * declares: packages shipped but not declared, grouped by where the SBOM says they came from;
 * packages declared at runtime but not observed; and version drift, between the image and the
 * lockfile at the commit it was built from, and between that commit and the branch head. A
 * difference is a fact about the stored inventories, not proof of a build defect or a fix: each
 * version carries the advisories the OSV match found for it, which is what such claims rest on.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import {
  identityOfPurl,
  isOsEcosystem,
  NODE_ECOSYSTEM,
  normalizedVersion,
  packageKey,
} from '../packages/matching/src/package-identity.ts'
import type { PackageIdentity } from '../packages/matching/src/package-identity.ts'
import type { Coverage } from '../shared/coverage.ts'
import type { ArtifactKind } from '../shared/findings-model.ts'
import { array, fields, string } from '../shared/json.ts'
import type { Component, ComputedProvenance, Contract } from './image-artifacts.ts'
import { imageInventory, storedComponents } from './image-inventory.ts'
import type { ImageCounts } from './image-inventory.ts'
import { refLabel, repositoryMappings } from './inventory-mapping.ts'
import type { MappingSource, WorkspaceCandidate, WorkspaceRef } from './inventory-mapping.ts'
import { lockfileCoverage } from './lockfile-coverage.ts'
import type { LockfileCoverage } from './lockfile-coverage.ts'
import {
  blobText,
  builtCommit,
  builtLockfile,
  contentPackages,
  repositorySnapshots,
} from './lockfile-store.ts'
import type { LockfilePackage } from './lockfile-store.ts'
import type { ScannedBuild } from './scanned-build.ts'

/** Where a package the lockfile doesn't declare came from, as far as the SBOM tells. */
type Origin = 'os' | 'base-image' | 'bundled' | 'go-binary' | 'unknown'

const ORIGINS: readonly Origin[] = ['os', 'base-image', 'bundled', 'go-binary', 'unknown']
const OS_CATALOGERS = new Set([
  'alpm-db-cataloger',
  'apk-db-cataloger',
  'dpkg-db-cataloger',
  'portage-cataloger',
  'rpm-db-cataloger',
])
// The runtime a base image provides and the package managers it installs with it.
const RUNTIME_TOOLING = [
  /^\/usr\/(?:local\/)?lib\/node_modules\/(?:npm|corepack)\//u,
  /^\/opt\/yarn-v[^/]+\//u,
  /\/(?:site|dist)-packages\/(?:pip|setuptools|wheel)(?:-[^/]*\.dist-info)?\//u,
]
// A file inside an archive, such as a jar in a jar, or a vendored copy inside a Python package.
const NESTED = [/\.(?:jar|war|ear|zip|whl|egg|tar|tgz)[:!]/u, /\/_vendor\//u]
const NODE_MODULES = 'node_modules/'
const PACKAGE_DIRECTORY = /^(?:@[^/]+\/)?[^/]+\//u
const GO_MODULE = /^module\s+(?<path>\S+)/mu
const LOCATION_PATH = /^syft:location:\d+:path$/u
const SHOWN_PATHS = 3
const collator = new Intl.Collator('en')

interface VersionAdvisories {
  readonly version: string
  /** The advisories matched to this version in this repository. */
  readonly advisories: readonly string[]
}

interface InventoryPackage {
  readonly ecosystem: string
  readonly name: string
  readonly versions: readonly VersionAdvisories[]
  /** Where the SBOM found it, a few of its paths. */
  readonly paths: readonly string[]
}

interface DriftEntry {
  readonly ecosystem: string
  readonly name: string
  /** The lockfile at the build for image drift, the build for branch drift. */
  readonly from: readonly VersionAdvisories[]
  /** The image for image drift, the branch head for branch drift. */
  readonly to: readonly VersionAdvisories[]
}

type Drift =
  | { readonly status: 'available'; readonly entries: readonly DriftEntry[] }
  | { readonly status: 'unknown'; readonly reason: string; readonly entries: readonly [] }

/** A lockfile the comparison read, and at which commit. */
interface ComparedLockfile {
  readonly path: string
  /** 'build' is the commit the images were built from; 'head' stands in when that one is unknown. */
  readonly at: 'build' | 'head'
  readonly commit: string | null
  /** Why the built commit's lockfile couldn't be used, when `at` is 'head'. */
  readonly reason: string | null
}

interface ServiceComparison {
  readonly service: string
  /** What the SBOM of a browser build covers. */
  readonly artifact?: ArtifactKind
  readonly reference: string
  readonly digest: string | null
  /** How bomscan computed the image's SBOM; null for one CI published. */
  readonly computed: ComputedProvenance | null
  /** Whether the image's SBOM is complete; null for unknown. */
  readonly coverage: Coverage | null
  readonly mapping: {
    readonly effective: WorkspaceRef | null
    readonly label: string
    readonly source: MappingSource
  }
  readonly lockfiles: readonly ComparedLockfile[]
  readonly counts: {
    readonly components: number
    /** Components with no package identity, such as versionless ones; they can't be compared. */
    readonly withoutIdentity: number
    /** Components the repository builds itself: its workspaces, its Go module or a git dependency. */
    readonly own: number
  }
  readonly undeclared: readonly { readonly origin: Origin; readonly packages: InventoryPackage[] }[]
  readonly declaredOnly: readonly InventoryPackage[]
  readonly drift: { readonly image: Drift; readonly branch: Drift }
}

interface RepositoryInventory {
  readonly repository: string
  readonly images: {
    /** 'missing' means bomscan never read an image artifact: what the images ship is unknown. */
    readonly state: 'current' | 'stale' | 'missing'
    readonly error: string | null
    readonly contract: Contract | null
    readonly scannedAt: number | null
    readonly position: ScannedBuild | null
  }
  /** What was read of the default branch's lockfiles, and what couldn't be, with the reasons. */
  readonly lockfiles: LockfileCoverage
  readonly build: { readonly commit: string | null; readonly problem: string | null }
  readonly candidates: readonly WorkspaceCandidate[]
  readonly services: readonly ServiceComparison[]
}

/** Packages by identity key, each with its display name and versions. */
type Versions = Map<string, { ecosystem: string; name: string; versions: Set<string> }>

interface Declared {
  readonly all: Versions
  readonly runtime: Versions
  /** Keys of entries that aren't registry packages: workspaces, git links, the Go module itself. */
  readonly own: ReadonlySet<string>
}

interface LockfileState {
  readonly path: string
  readonly status: 'available' | 'absent' | 'unknown'
  readonly reason: string | null
  readonly commit: string | null
  readonly packages: readonly LockfilePackage[]
  readonly content: string | null
}

function add(target: Versions, identity: PackageIdentity): void {
  const key = packageKey(identity)
  const entry = target.get(key) ?? {
    ecosystem: identity.ecosystem,
    name: identity.name,
    versions: new Set<string>(),
  }
  entry.versions.add(normalizedVersion(identity.ecosystem, identity.version))
  target.set(key, entry)
}

/** What a lockfile, or one workspace of it, declares. */
function declaredIn(lockfiles: readonly LockfileState[], workspace: string | null): Declared {
  const all: Versions = new Map()
  const runtime: Versions = new Map()
  const own = new Set<string>()
  for (const lockfile of lockfiles) {
    const module = posix.basename(lockfile.path) === 'go.mod' ? lockfile.content : null
    const path = module === null ? undefined : GO_MODULE.exec(module)?.groups?.['path']
    if (path !== undefined) {
      own.add(packageKey({ ecosystem: 'Go', name: path }))
    }
    for (const found of lockfile.packages) {
      if (found.purl === null) {
        own.add(packageKey(found))
        continue
      }
      const scope = workspace === null ? found.scope : found.workspaces?.[workspace]
      if (scope === undefined || scope === null) {
        continue
      }
      add(all, found)
      if (scope === 'runtime') {
        add(runtime, found)
      }
    }
  }
  return { all, own, runtime }
}

function identityOf(component: Component): PackageIdentity | null {
  return component.purl === null ? null : identityOfPurl(component.purl)
}

function pathsOf(component: Component): string[] {
  return component.origin
    .filter(([name]) => LOCATION_PATH.test(name) || name === 'occurrence')
    .map(([, path]) => path)
}

/** A package.json below another package's directory, not at a node_modules package's root. */
function insidePackage(path: string): boolean {
  const at = path.lastIndexOf(NODE_MODULES)
  if (at === -1 || !path.endsWith('/package.json')) {
    return false
  }
  const rest = path.slice(at + NODE_MODULES.length).replace(PACKAGE_DIRECTORY, '')
  return rest !== 'package.json'
}

/**
 * Where a component came from: an OS package by its purl or cataloger, a module of a Go binary,
 * the base image's runtime and its package managers, a package found inside another one or in an
 * SBOM the image carries, or unknown.
 */
function originOf(component: Component, identity: PackageIdentity): Origin {
  const foundBy = component.origin.find(([name]) => name === 'syft:package:foundBy')?.[1] ?? ''
  const paths = pathsOf(component)
  if (isOsEcosystem(identity.ecosystem) || OS_CATALOGERS.has(foundBy)) {
    return 'os'
  }
  if (foundBy === 'go-module-binary-cataloger') {
    return 'go-binary'
  }
  if (
    identity.ecosystem === NODE_ECOSYSTEM ||
    foundBy === 'binary-classifier-cataloger' ||
    paths.some((path) => RUNTIME_TOOLING.some((pattern) => pattern.test(path)))
  ) {
    return 'base-image'
  }
  if (
    foundBy === 'sbom-cataloger' ||
    paths.some((path) => insidePackage(path) || NESTED.some((pattern) => pattern.test(path)))
  ) {
    return 'bundled'
  }
  return 'unknown'
}

/** Advisory IDs of a repository's matched findings, by package identity and version. */
async function advisoryIndex(
  database: Database,
  repository: string,
): Promise<Map<string, string[]>> {
  const rows: unknown = await database.all(
    `SELECT DISTINCT advisory, ecosystem, name, version FROM findings
     WHERE repository = ? AND origin = 'match' ORDER BY advisory`,
    repository,
  )
  const index = new Map<string, string[]>()
  for (const value of array(rows)) {
    const row = fields(value)
    const ecosystem = string(row.get('ecosystem'))
    const key = `${packageKey({ ecosystem, name: string(row.get('name')) })}\u0000${normalizedVersion(ecosystem, string(row.get('version')))}`
    index.set(key, [...(index.get(key) ?? []), string(row.get('advisory'))])
  }
  return index
}

type Advise = (key: string, versions: Iterable<string>) => VersionAdvisories[]

function adviser(index: ReadonlyMap<string, readonly string[]>): Advise {
  return (key, versions) =>
    [...versions]
      .toSorted()
      .map((version) => ({ advisories: index.get(`${key}\u0000${version}`) ?? [], version }))
}

function sameVersions(left: ReadonlySet<string>, right: ReadonlySet<string>): boolean {
  return left.size === right.size && [...left].every((version) => right.has(version))
}

function byName<T extends { readonly ecosystem: string; readonly name: string }>(
  items: readonly T[],
): T[] {
  return items.toSorted(
    (left, right) =>
      collator.compare(left.name, right.name) || collator.compare(left.ecosystem, right.ecosystem),
  )
}

async function headLockfile(
  database: Database,
  path: string,
  snapshot: {
    readonly blobSha: string | null
    readonly commit: string | null
    readonly problem: string | null
  },
): Promise<LockfileState> {
  if (snapshot.blobSha === null) {
    return {
      commit: null,
      content: null,
      packages: [],
      path,
      reason: snapshot.problem ?? 'The lockfile could not be read.',
      status: 'unknown',
    }
  }
  return {
    commit: snapshot.commit,
    content: await blobText(database, snapshot.blobSha),
    packages: await contentPackages(database, snapshot.blobSha, posix.basename(path)),
    path,
    reason: null,
    status: 'available',
  }
}

async function builtLockfileState(
  database: Database,
  repository: string,
  path: string,
): Promise<LockfileState> {
  const unknown = (commit: string | null, reason: string): LockfileState => ({
    commit,
    content: null,
    packages: [],
    path,
    reason,
    status: 'unknown',
  })
  const build = await builtCommit(database, repository)
  if (build === null) {
    return unknown(null, 'The image artifact names no build commit.')
  }
  if (build.problem !== null) {
    return unknown(build.commit, build.problem)
  }
  const found = await builtLockfile(database, repository, path)
  if (found === null) {
    return {
      commit: build.commit,
      content: null,
      packages: [],
      path,
      reason: `${path} did not exist at the built commit.`,
      status: 'absent',
    }
  }
  if (found.blobSha === null) {
    return unknown(build.commit, found.problem ?? 'The lockfile could not be read.')
  }
  return {
    commit: build.commit,
    content: await blobText(database, found.blobSha),
    packages: await contentPackages(database, found.blobSha, posix.basename(path)),
    path,
    reason: null,
    status: 'available',
  }
}

interface Lockfiles {
  readonly head: ReadonlyMap<string, LockfileState>
  readonly built: ReadonlyMap<string, LockfileState>
}

async function lockfilesOf(database: Database, repository: string): Promise<Lockfiles> {
  const snapshots = [...(await repositorySnapshots(database, repository))]
  const head = await Promise.all(
    snapshots.map(
      async ([path, snapshot]) => [path, await headLockfile(database, path, snapshot)] as const,
    ),
  )
  const built = await Promise.all(
    snapshots.map(
      async ([path]) => [path, await builtLockfileState(database, repository, path)] as const,
    ),
  )
  return { built: new Map(built), head: new Map(head) }
}

/** The basis of the comparison: each lockfile at the build, or at the head when that is unknown. */
function basisOf(
  lockfiles: Lockfiles,
  paths: readonly string[],
): {
  readonly states: LockfileState[]
  readonly compared: ComparedLockfile[]
} {
  const chosen = paths.flatMap(
    (path): { readonly compared: ComparedLockfile; readonly state: LockfileState }[] => {
      const built = lockfiles.built.get(path)
      const head = lockfiles.head.get(path)
      if (built?.status === 'available') {
        return [
          { compared: { at: 'build', commit: built.commit, path, reason: null }, state: built },
        ]
      }
      if (head?.status === 'available') {
        const reason = built?.reason ?? null
        return [{ compared: { at: 'head', commit: head.commit, path, reason }, state: head }]
      }
      return []
    },
  )
  return {
    compared: chosen.map((entry) => entry.compared),
    states: chosen.map((entry) => entry.state),
  }
}

function imageDrift(
  lockfiles: Lockfiles,
  paths: readonly string[],
  workspace: string | null,
  image: Versions,
  advise: Advise,
): Drift {
  const unknown = paths
    .map((path) => lockfiles.built.get(path))
    .filter((state) => state?.status !== 'available')
  if (paths.length === 0) {
    return {
      entries: [],
      reason: 'The repository has no lockfile to compare with.',
      status: 'unknown',
    }
  }
  if (unknown.length > 0) {
    const reasons = unknown.map((state) => state?.reason ?? 'The lockfile at the build is unknown.')
    return { entries: [], reason: reasons.join(' '), status: 'unknown' }
  }
  const declared = declaredIn(
    paths.flatMap((path) => lockfiles.built.get(path) ?? []),
    workspace,
  )
  const entries = [...image].flatMap(([key, shipped]): DriftEntry[] => {
    const lockfile = declared.runtime.get(key) ?? declared.all.get(key)
    if (lockfile === undefined || sameVersions(lockfile.versions, shipped.versions)) {
      return []
    }
    return [
      {
        ecosystem: shipped.ecosystem,
        from: advise(key, lockfile.versions),
        name: lockfile.name,
        to: advise(key, shipped.versions),
      },
    ]
  })
  return { entries: byName(entries), status: 'available' }
}

function branchDrift(
  lockfiles: Lockfiles,
  paths: readonly string[],
  workspace: string | null,
  advise: Advise,
): Drift {
  if (paths.length === 0) {
    return {
      entries: [],
      reason: 'The repository has no lockfile to compare with.',
      status: 'unknown',
    }
  }
  const states = paths.map((path) => ({
    built: lockfiles.built.get(path),
    head: lockfiles.head.get(path),
  }))
  const unknown = states.filter(
    (state) => state.built?.status !== 'available' || state.head?.status !== 'available',
  )
  if (unknown.length > 0) {
    const reasons = unknown.map(
      (state) =>
        (state.built?.status === 'available' ? state.head?.reason : state.built?.reason) ??
        'The lockfile is unknown.',
    )
    return { entries: [], reason: reasons.join(' '), status: 'unknown' }
  }
  const built = declaredIn(
    states.flatMap((state) => state.built ?? []),
    workspace,
  ).all
  const head = declaredIn(
    states.flatMap((state) => state.head ?? []),
    workspace,
  ).all
  const keys = new Set([...built.keys(), ...head.keys()])
  const entries = [...keys].flatMap((key): DriftEntry[] => {
    const before = built.get(key)
    const after = head.get(key)
    const from = before?.versions ?? new Set<string>()
    const to = after?.versions ?? new Set<string>()
    const named = after ?? before
    if (named === undefined || sameVersions(from, to)) {
      return []
    }
    return [
      {
        ecosystem: named.ecosystem,
        from: advise(key, from),
        name: named.name,
        to: advise(key, to),
      },
    ]
  })
  return { entries: byName(entries), status: 'available' }
}

function packagesFrom(
  versions: Versions,
  advise: Advise,
  paths: (key: string) => readonly string[] = () => [],
): InventoryPackage[] {
  return byName(
    [...versions].map(([key, entry]) => ({
      ecosystem: entry.ecosystem,
      name: entry.name,
      paths: paths(key).slice(0, SHOWN_PATHS),
      versions: advise(key, entry.versions),
    })),
  )
}

async function compareService(
  database: Database,
  repository: string,
  image: Pick<ImageCounts, 'service' | 'reference' | 'digest' | 'computed' | 'coverage'>,
  mapping: { readonly effective: WorkspaceRef | null; readonly source: MappingSource },
  lockfiles: Lockfiles,
  advise: Advise,
): Promise<ServiceComparison> {
  const { effective } = mapping
  const paths = effective === null ? [...lockfiles.head.keys()] : [effective.lockfile]
  const workspace = effective?.workspace ?? null
  const basis = basisOf(lockfiles, paths)
  const declared = declaredIn(basis.states, workspace)
  const components = await storedComponents(database, repository, image.service)
  const shipped: Versions = new Map()
  const undeclared = new Map<Origin, Versions>(ORIGINS.map((origin) => [origin, new Map()]))
  const shippedPaths = new Map<string, string[]>()
  let withoutIdentity = 0
  let own = 0
  let counted = 0
  for (const component of components) {
    if (component.type === 'file' || component.type === 'operating-system') {
      continue
    }
    counted += 1
    const identity = identityOf(component)
    if (identity === null) {
      withoutIdentity += 1
      continue
    }
    const key = packageKey(identity)
    if (declared.own.has(key)) {
      own += 1
      continue
    }
    const origin = originOf(component, identity)
    // The base image's runtime and package managers aren't what the lockfile builds.
    if (origin !== 'base-image') {
      add(shipped, identity)
    }
    if (!declared.all.has(key)) {
      const group = undeclared.get(origin)
      const pathKey = `${origin}\u0000${key}`
      if (group !== undefined) {
        add(group, identity)
        shippedPaths.set(pathKey, [...(shippedPaths.get(pathKey) ?? []), ...pathsOf(component)])
      }
    }
  }
  const declaredOnly: Versions = new Map([...declared.runtime].filter(([key]) => !shipped.has(key)))
  return {
    computed: image.computed,
    counts: { components: counted, own, withoutIdentity },
    coverage: image.coverage,
    declaredOnly: packagesFrom(declaredOnly, advise),
    digest: image.digest,
    drift: {
      branch: branchDrift(lockfiles, paths, workspace, advise),
      image: imageDrift(lockfiles, paths, workspace, shipped, advise),
    },
    lockfiles: basis.compared,
    mapping: {
      effective,
      label: effective === null ? 'every lockfile of the repository' : refLabel(effective),
      source: mapping.source,
    },
    reference: image.reference,
    service: image.service,
    undeclared: ORIGINS.map((origin) => ({
      origin,
      packages: packagesFrom(undeclared.get(origin) ?? new Map(), advise, (key) => [
        ...new Set(shippedPaths.get(`${origin}\u0000${key}`)),
      ]),
    })),
  }
}

/** One repository's images next to its lockfiles, service by service. */
async function repositoryInventory(
  database: Database,
  repository: string,
): Promise<RepositoryInventory> {
  const state = await imageInventory(database, repository)
  const { inventory } = state
  const images = inventory?.images ?? []
  const mappings = await repositoryMappings(
    database,
    repository,
    images.map((image) => image.service),
  )
  const lockfiles = await lockfilesOf(database, repository)
  const advise = adviser(await advisoryIndex(database, repository))
  const build = await builtCommit(database, repository)
  const services = await Promise.all(
    images.map(async (image, index) => {
      const mapping = mappings.services[index] ?? { effective: null, source: 'none' as const }
      return await compareService(database, repository, image, mapping, lockfiles, advise)
    }),
  )
  let imageState: RepositoryInventory['images']['state'] = 'missing'
  if (inventory !== null) {
    imageState = state.stale ? 'stale' : 'current'
  }
  return {
    build: { commit: build?.commit ?? null, problem: build?.problem ?? null },
    candidates: mappings.candidates,
    images: {
      contract: inventory?.contract ?? null,
      error: state.error,
      position: inventory?.position ?? null,
      scannedAt: inventory?.scannedAt ?? null,
      state: imageState,
    },
    lockfiles: await lockfileCoverage(database, repository),
    repository,
    services,
  }
}

/** Every stored repository's inventory comparison. */
async function inventories(
  database: Database,
  repositories: readonly string[],
): Promise<RepositoryInventory[]> {
  // One at a time: every query goes through the one database connection anyway.
  return await repositories.reduce<Promise<RepositoryInventory[]>>(
    async (done, repository) => [...(await done), await repositoryInventory(database, repository)],
    Promise.resolve([]),
  )
}

export { advisoryIndex, identityOf, inventories, originOf, pathsOf, repositoryInventory }
export type { InventoryPackage, Origin, RepositoryInventory, ServiceComparison, VersionAdvisories }
