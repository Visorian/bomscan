/*
 * Compare the scanned build's lockfiles with the current branch to find package versions
 * the branch has dropped since the scan. If either side is unreadable, the result is unknown.
 * Dropping a version says nothing about the advisories of its replacement.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'
import type { PackageIdentity } from '@visorian/bomscan-matching'

import { array, fields, string } from '../shared/json.ts'
import { builtCommit, contentPackages, repositorySnapshots } from './lockfile-store.ts'
import type { LockfilePackage } from './lockfile-store.ts'

/** One lockfile on one side: its packages, why they are unknown, or that the path has none. */
type LockState =
  | {
      readonly status: 'available'
      /** `ecosystem name version` of every package it installs. */
      readonly packages: ReadonlySet<string>
      /** The versions it installs per `ecosystem name`. */
      readonly versions: ReadonlyMap<string, readonly string[]>
    }
  | { readonly status: 'unknown'; readonly problem: string }
  | { readonly status: 'absent' }

/** A repository's lockfiles at its scanned build and on a branch, by repository path. */
interface BranchLockfiles {
  /** The scanned build's commit, and why its lockfiles couldn't be read; null when none is named. */
  readonly build: { readonly commit: string; readonly problem: string | null } | null
  readonly built: ReadonlyMap<string, LockState>
  readonly branch: ReadonlyMap<string, LockState>
}

/** Whether the branch still installs a version the scanned build installed. */
interface BranchFix {
  readonly state: 'fixed' | 'installed' | 'unknown'
  /** Why the state is unknown; null otherwise. */
  readonly reason: string | null
  /** The lockfiles of the build that installed it; for `installed`, those that still do. */
  readonly paths: readonly string[]
  /** For `fixed`, the versions of the package those lockfiles install on the branch now. */
  readonly versions: readonly string[]
}

/** The OSV ecosystems of the lockfiles bomscan reads; anything else, such as `Debian:13`, isn't. */
const lockfileEcosystems = new Set([
  'ConanCenter',
  'CRAN',
  'crates.io',
  'Go',
  'Hackage',
  'Hex',
  'Maven',
  'npm',
  'NuGet',
  'Packagist',
  'Pub',
  'PyPI',
  'RubyGems',
])

function identityKey(identity: PackageIdentity): string {
  return `${identity.ecosystem} ${identity.name} ${identity.version}`
}

/** The state of a lockfile whose packages were read. */
function lockState(packages: readonly Pick<LockfilePackage, keyof PackageIdentity>[]): LockState {
  const versions = new Map<string, string[]>()
  for (const found of packages) {
    const name = `${found.ecosystem} ${found.name}`
    versions.set(name, [...(versions.get(name) ?? []), found.version])
  }
  return {
    packages: new Set(packages.map((found) => identityKey(found))),
    status: 'available',
    versions,
  }
}

function listed(paths: readonly string[]): string {
  return paths.join(', ')
}

function unknown(reason: string, paths: readonly string[] = []): BranchFix {
  return { paths, reason, state: 'unknown', versions: [] }
}

/**
 * `fixed` when every lockfile of the build that installed the version is readable on the branch
 * and no longer installs it; `installed` while any still does; otherwise unknown, including for
 * what no lockfile of the build installed, such as an OS package or one of the base image.
 */
function branchFix(lockfiles: BranchLockfiles, identity: PackageIdentity): BranchFix {
  if (!lockfileEcosystems.has(identity.ecosystem)) {
    return unknown(`No lockfile installs ${identity.ecosystem} packages; the image brings it.`)
  }
  const { build } = lockfiles
  if (build === null) {
    return unknown('No scanned build was named for this repository.')
  }
  if (build.problem !== null) {
    return unknown(build.problem)
  }
  const key = identityKey(identity)
  const built = [...lockfiles.built]
  const from = built
    .filter(([, state]) => state.status === 'available' && state.packages.has(key))
    .map(([path]) => path)
  if (from.length === 0) {
    const unreadable = built.filter(([, state]) => state.status === 'unknown').map(([path]) => path)
    return unreadable.length > 0
      ? unknown(`The build's ${listed(unreadable)} could not be read.`)
      : unknown('No lockfile of the scanned build installs it; the image brings it otherwise.')
  }
  const now = from.map((path) => ({ path, state: lockfiles.branch.get(path) }))
  const installed = now
    .filter(({ state }) => state?.status === 'available' && state.packages.has(key))
    .map(({ path }) => path)
  if (installed.length > 0) {
    return { paths: installed, reason: null, state: 'installed', versions: [] }
  }
  const unreadable = now.filter(({ state }) => state?.status === 'unknown').map(({ path }) => path)
  if (unreadable.length > 0) {
    return unknown(`The branch's ${listed(unreadable)} could not be read.`, from)
  }
  const name = `${identity.ecosystem} ${identity.name}`
  const versions = now.flatMap(({ state }) =>
    state?.status === 'available' ? (state.versions.get(name) ?? []) : [],
  )
  return { paths: from, reason: null, state: 'fixed', versions: [...new Set(versions)] }
}

async function storedState(
  database: Database,
  path: string,
  blobSha: string | null,
  problem: string | null,
): Promise<LockState> {
  if (problem !== null || blobSha === null) {
    return { problem: problem ?? 'The lockfile could not be read.', status: 'unknown' }
  }
  return lockState(await contentPackages(database, blobSha, posix.basename(path)))
}

/**
 * A repository's stored lockfiles at its scanned build and on its default branch. A branch
 * snapshot whose newest content couldn't be read is unknown, though its older packages are kept.
 */
async function branchLockfiles(database: Database, repository: string): Promise<BranchLockfiles> {
  const build = await builtCommit(database, repository)
  const rows: unknown = await database.all(
    'SELECT path, blob_sha, problem FROM built_lockfiles WHERE repository = ? ORDER BY path',
    repository,
  )
  const built = await Promise.all(
    array(rows).map(async (row) => {
      const data = fields(row)
      const path = string(data.get('path'))
      const blob = data.get('blob_sha')
      const problem = data.get('problem')
      const state = await storedState(
        database,
        path,
        typeof blob === 'string' ? blob : null,
        typeof problem === 'string' ? problem : null,
      )
      return [path, state] as const
    }),
  )
  const snapshots = [...(await repositorySnapshots(database, repository)).values()]
  const branch = await Promise.all(
    snapshots.map(
      async (snapshot) =>
        [
          snapshot.path,
          await storedState(database, snapshot.path, snapshot.blobSha, snapshot.problem),
        ] as const,
    ),
  )
  return { branch: new Map(branch), build, built: new Map(built) }
}

export { branchFix, branchLockfiles, lockfileEcosystems, lockState }
export type { BranchFix, BranchLockfiles, LockState }
