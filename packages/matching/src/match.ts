/*
 * Turns the output of one OSV-Scanner run over image SBOMs and lockfiles, and the Node.js core
 * advisories, into findings: one per advisory group and package version, with every image and
 * lockfile that has the package.
 */
import { array, fields, string } from './json.ts'
import { extractNodeRuntimes, matchNodeRuntimes } from './node-advisories.ts'
import type { NodeAdvisory } from './node-advisories.ts'
import { findingKey, findingsOf } from './osv-findings.ts'
import type { Finding, FindingLocation, PackageIdentity, Scope } from './osv-findings.ts'
import { nodeRuntimeVersion } from './package-identity.ts'

/** The OSV-Scanner release whose output this code is tested with. */
const OSV_SCANNER_VERSION = '2.8.1'

/** An image's CycloneDX SBOM. The scanner reads it as `normalizeSbomForOsv` returns it. */
interface ImageInput {
  /** The path the scanner's output names the SBOM file by. */
  readonly path: string
  /** The name findings give the image. */
  readonly service: string
  readonly sbom: unknown
}

interface LockfileInput {
  /** The path the scanner's output names the lockfile by. */
  readonly path: string
  /** The path findings give the lockfile, such as its path in the repository. */
  readonly lockfile: string
  /** Its packages by the ecosystem, name and version OSV-Scanner reports, to tell runtime from dev. */
  readonly packages: readonly (PackageIdentity & { readonly scope: Scope | null })[]
  /** The installed `name@version` that also satisfy a peer dependency. npm packages only. */
  readonly peers: ReadonlySet<string>
}

interface MatchInput {
  readonly images: readonly ImageInput[]
  readonly lockfiles?: readonly LockfileInput[]
  /**
   * The parsed `--format=json --all-packages` output of one run over all these files. Results for
   * other paths are left out.
   */
  readonly osv: unknown
  /** Without it, Node.js runtimes count as unmatched. */
  readonly nodeAdvisories?: readonly NodeAdvisory[] | undefined
}

/** A package of an image's SBOM that neither OSV nor the Node.js advisories cover. */
interface UnmatchedComponent {
  readonly service: string
  readonly name: string
  readonly version: string | null
  readonly reason: string
}

interface MatchResult {
  readonly findings: readonly Finding[]
  readonly unmatched: readonly UnmatchedComponent[]
}

type Locate = (identity: PackageIdentity) => FindingLocation

function packageKey({ ecosystem, name, version }: PackageIdentity): string {
  return `${ecosystem} ${name} ${version}`
}

/** Where a lockfile has a package: runtime if any entry of it needs it to run. */
function lockfileLocation(input: LockfileInput): Locate {
  const scopes = new Map<string, Set<Scope | null>>()
  for (const entry of input.packages) {
    const key = packageKey(entry)
    scopes.set(key, (scopes.get(key) ?? new Set()).add(entry.scope))
  }
  return (identity) => {
    const found = scopes.get(packageKey(identity))
    let scope: Scope | null = null
    if (found?.has('runtime') === true) {
      scope = 'runtime'
    } else if (found?.has('dev') === true) {
      scope = 'dev'
    }
    const peer =
      identity.ecosystem === 'npm' && input.peers.has(`${identity.name}@${identity.version}`)
    return { kind: 'lockfile', path: input.lockfile, ...(peer ? { peer } : {}), scope }
  }
}

/** The image a source path names, also as `<path>:<occurrence>`. */
function imageForPath(images: readonly ImageInput[], path: string): ImageInput | undefined {
  return (
    images.find((image) => image.path === path) ??
    images.find((image) => path.startsWith(`${image.path}:`))
  )
}

function unmatchedComponents({ images, nodeAdvisories, osv }: MatchInput): UnmatchedComponent[] {
  return array(fields(osv).get('results') ?? []).flatMap((value) => {
    const result = fields(value)
    const image = imageForPath(images, string(fields(result.get('source')).get('path')))
    if (image === undefined) {
      return []
    }
    return array(result.get('packages') ?? []).flatMap((entry) => {
      const found = fields(fields(entry).get('package'))
      const ecosystem = found.get('ecosystem')
      if (typeof ecosystem === 'string' && ecosystem !== '') {
        return []
      }
      const purl = found.get('purl')
      if (
        nodeAdvisories !== undefined &&
        typeof purl === 'string' &&
        nodeRuntimeVersion(purl) !== null
      ) {
        return []
      }
      const version = found.get('version')
      return [
        {
          name: string(found.get('name')),
          reason: 'OSV-Scanner gives it no ecosystem to match',
          service: image.service,
          version: typeof version === 'string' ? version : null,
        },
      ]
    })
  })
}

function mergeFindings(primary: readonly Finding[], extra: readonly Finding[]): Finding[] {
  if (extra.length === 0) {
    return [...primary]
  }
  const byKey = new Map<string, Finding>()
  for (const finding of [...primary, ...extra]) {
    const key = findingKey(finding)
    const existing = byKey.get(key)
    if (existing === undefined) {
      byKey.set(key, finding)
      continue
    }
    const mergedLocations = [...existing.locations, ...finding.locations]
    byKey.set(key, {
      ...existing,
      locations: mergedLocations.filter(
        (entry, index) =>
          mergedLocations.findIndex(
            (other) => other.kind === entry.kind && other.path === entry.path,
          ) === index,
      ),
    })
  }
  return [...byKey.values()]
}

/** The findings of the given images and lockfiles, and the image components nothing matched. */
function matchPackages(input: MatchInput): MatchResult {
  const { images, lockfiles = [], nodeAdvisories = [], osv } = input
  const lockfileLocations = new Map(
    lockfiles.map((lockfile) => [lockfile.path, lockfileLocation(lockfile)]),
  )
  const osvFindings = findingsOf(osv, (path, identity) => {
    const locate = lockfileLocations.get(path)
    if (locate !== undefined) {
      return locate(identity)
    }
    const image = imageForPath(images, path)
    return image === undefined ? null : { kind: 'image', path: image.service, scope: null }
  })
  return {
    findings: mergeFindings(
      osvFindings,
      matchNodeRuntimes(extractNodeRuntimes(images), nodeAdvisories),
    ),
    unmatched: unmatchedComponents(input),
  }
}

export { matchPackages, OSV_SCANNER_VERSION }
export type { ImageInput, LockfileInput, MatchInput, MatchResult, UnmatchedComponent }
