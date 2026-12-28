import { parseRanges } from '../packages/matching/src/osv-findings.ts'
import type {
  AffectedRange,
  FindingLocation,
  Severity,
} from '../packages/matching/src/osv-findings.ts'
/*
 * The Findings tab's data as `GET /api/findings` answers it, and its parser. The server builds it
 * from the stored findings; the page reads it back through `parseFindingsFeed`, so a changed
 * response fails there instead of deeper in the page.
 */
import type { BranchFix } from '../server/branch-fixes.ts'
import type { Contract } from '../server/image-artifacts.ts'
import type { ImportKind } from '../server/import-targets.ts'
import type { CoveredLockfile, LockfileCoverage } from '../server/lockfile-coverage.ts'
import type { ScannedBuild } from '../server/scanned-build.ts'
import { coverageOf } from './coverage.ts'
import type { Coverage } from './coverage.ts'
import { array, boolean, fields, number, oneOf, optional, string } from './json.ts'
import { parseRemediation } from './remediation-model.ts'
import type { Remediation } from './remediation-model.ts'
import { repositoryFailures } from './repository-problem.ts'
import { parseSelection } from './settings-model.ts'
import type { RepositorySelection } from './settings-model.ts'

const severities = ['critical', 'high', 'medium', 'low', 'unknown'] as const satisfies Severity[]

/** What an SBOM of a browser build covers. */
const artifactKinds = ['generated', 'source', 'dependencies', 'go', 'runtime', 'lockfile'] as const
type ArtifactKind = (typeof artifactKinds)[number]

/** One image of a repository's newest scanned build, with what its inventory couldn't identify. */
interface FeedImage {
  readonly service: string
  /** The source declared by the bundle, or the engine and runtime that built this image. */
  readonly source: string
  readonly reference: string
  readonly components: number
  /** Components without a versioned purl of a type OSV matches. */
  readonly unmatched: number
  /** Whether bomscan computed its SBOM by rebuilding the Dockerfile, instead of CI publishing it. */
  readonly computed: boolean
  /** Whether its SBOM is complete; null for unknown. */
  readonly coverage: Coverage | null
  /** Set for browser builds, except ones saved by earlier versions. */
  readonly artifact?: ArtifactKind
}

/** What bomscan read of one repository, and how far that reaches. */
/** What to build of a public repository in the browser, and how. */
interface BuildRequest {
  readonly repository: string
  /** A branch, tag or commit; empty for the default branch. */
  readonly ref: string
  readonly directory: string
  readonly entry: string
  readonly pythonVersion?: string
  readonly scripts?: 'auto' | 'run' | 'skip'
}

/** `unsupported` scripts cannot run in the guest. `none` also covers Go, whose inventory a
 * frontend script does not change. */
const scriptStates = ['ran', 'skipped', 'unsupported', 'none'] as const

/** A browser build's saved options, which its next refresh repeats. */
interface RepositoryBuild {
  readonly request: BuildRequest
  /** The commit it was built from. */
  readonly sha: string
  /** The package chosen in a workspace. */
  readonly workspace?: string
  /** What happened to the build script. Unset if an earlier version saved the build. */
  readonly script?: (typeof scriptStates)[number]
}

interface FeedRepository {
  readonly repository: string
  /** Set when a browser build made its inventory. */
  readonly build?: RepositoryBuild
  /** When its findings were matched; null before the first match that succeeded. */
  readonly matchedAt: number | null
  /** Why the last match failed; the findings of the last success stay. */
  readonly matchError: string | null
  /** Image packages the match couldn't give OSV, such as ones without an ecosystem. */
  readonly unresolved: number
  /**
   * `none` before any image artifact was read, so what the images ship is unknown; `stale` when the
   * last read failed and the stored inventory is older.
   */
  readonly imageState: 'none' | 'stale' | 'read'
  readonly imageError: string | null
  readonly contract: Contract | null
  readonly artifactId: number | null
  readonly importKind: ImportKind | null
  readonly scannedAt: number | null
  readonly position: ScannedBuild | null
  readonly images: readonly FeedImage[]
  /** What was read of its default branch's lockfiles, and what couldn't be, with the reasons. */
  readonly lockfiles: LockfileCoverage
  /** CI's `bun audit --ignore` advisories, and whether a finding still has each. */
  readonly ignores: readonly {
    readonly advisory: string
    readonly reason: string | null
    readonly matched: boolean
  }[]
}

/** One advisory group and package version in one repository, with where it occurs. */
interface FeedFinding {
  readonly key: string
  readonly repository: string
  readonly advisory: string
  readonly ids: readonly string[]
  readonly cves: readonly string[]
  readonly ecosystem: string
  readonly name: string
  readonly version: string
  readonly purl: string | null
  readonly severity: Severity
  readonly summary: string
  readonly fixed: readonly string[]
  /** The fix of the range the installed version is in, where OSV's ranges name it. */
  readonly soleFix: string | null
  /** OSV's ranges of the package, where they tell whether a version is affected; else null. */
  readonly ranges: readonly AffectedRange[] | null
  readonly url: string
  readonly locations: readonly FindingLocation[]
  readonly ignored: { readonly advisory: string; readonly reason: string | null } | null
  /** For a finding in an image, whether the default branch dropped it since; null otherwise. */
  readonly branch: BranchFix | null
  readonly remediation: Remediation
}

interface FindingsFeed {
  /** Includes selected repositories and whole owners before their first refresh. */
  readonly selection: RepositorySelection
  readonly repositories: readonly FeedRepository[]
  readonly findings: readonly FeedFinding[]
}

function strings(value: unknown): string[] {
  return array(value).map((entry) => string(entry))
}

function location(value: unknown): FindingLocation {
  const data = fields(value)
  return {
    kind: data.get('kind') === 'image' ? 'image' : 'lockfile',
    path: string(data.get('path')),
    ...(data.get('peer') === true ? { peer: true } : {}),
    scope: optional(data.get('scope'), (scope) => oneOf(scope, ['runtime', 'dev'])),
  }
}

function branchOf(value: unknown): BranchFix {
  const data = fields(value)
  const state = data.get('state')
  if (state !== 'fixed' && state !== 'installed' && state !== 'unknown') {
    throw new TypeError('Invalid branch state.')
  }
  return {
    paths: strings(data.get('paths')),
    reason: optional(data.get('reason'), string),
    state,
    versions: strings(data.get('versions')),
  }
}

function positionOf(value: unknown): ScannedBuild {
  const data = fields(value)
  return {
    behind: optional(data.get('behind'), number),
    branch: string(data.get('branch')),
    committedAt: optional(data.get('committedAt'), number),
    newer: optional(data.get('newer'), (newer) => {
      if (newer === 'none') {
        return newer
      }
      const entry = fields(newer)
      return {
        builtAt: optional(entry.get('builtAt'), number),
        runUrl: string(entry.get('runUrl')),
        sha: string(entry.get('sha')),
      }
    }),
    runUrl: optional(data.get('runUrl'), string),
    sha: string(data.get('sha')),
  }
}

function finding(value: unknown): FeedFinding {
  const data = fields(value)
  return {
    advisory: string(data.get('advisory')),
    branch: optional(data.get('branch'), branchOf),
    cves: strings(data.get('cves')),
    ecosystem: string(data.get('ecosystem')),
    fixed: strings(data.get('fixed')),
    ids: strings(data.get('ids')),
    ignored: optional(data.get('ignored'), (ignored) => {
      const entry = fields(ignored)
      return {
        advisory: string(entry.get('advisory')),
        reason: optional(entry.get('reason'), string),
      }
    }),
    key: string(data.get('key')),
    locations: array(data.get('locations')).map((entry) => location(entry)),
    name: string(data.get('name')),
    purl: optional(data.get('purl'), string),
    ranges: optional(data.get('ranges'), parseRanges),
    remediation: parseRemediation(data.get('remediation')),
    repository: string(data.get('repository')),
    severity: oneOf(data.get('severity'), severities),
    soleFix: optional(data.get('soleFix'), string),
    summary: string(data.get('summary')),
    url: string(data.get('url')),
    version: string(data.get('version')),
  }
}

function imageStateOf(value: unknown): FeedRepository['imageState'] {
  if (value === 'none' || value === 'stale' || value === 'read') {
    return value
  }
  throw new TypeError('Invalid image state.')
}

function contractOf(value: unknown): Contract {
  if (value === 'bomscan-sboms.json' || value === 'bomscan-engine' || value === 'imported') {
    return value
  }
  throw new TypeError('Invalid artifact contract.')
}

function lockfileStateOf(value: unknown): CoveredLockfile['state'] {
  if (value === 'read' || value === 'unsupported' || value === 'unreadable') {
    return value
  }
  throw new TypeError('Invalid lockfile state.')
}

function lockfileCoverageOf(value: unknown): LockfileCoverage {
  const data = fields(value)
  return {
    checkedAt: optional(data.get('checkedAt'), number),
    ...(data.has('failure')
      ? { failure: optional(data.get('failure'), (reason) => oneOf(reason, repositoryFailures)) }
      : {}),
    collected: boolean(data.get('collected')),
    complete: boolean(data.get('complete')),
    lockfiles: array(data.get('lockfiles')).map((entry) => {
      const lockfile = fields(entry)
      return {
        kept: boolean(lockfile.get('kept')),
        path: string(lockfile.get('path')),
        problem: optional(lockfile.get('problem'), string),
        state: lockfileStateOf(lockfile.get('state')),
      }
    }),
    problem: optional(data.get('problem'), string),
    treeProblem: optional(data.get('treeProblem'), string),
    ...(data.has('peerProblem') ? { peerProblem: string(data.get('peerProblem')) } : {}),
  }
}

function buildOf(value: unknown): RepositoryBuild {
  const data = fields(value)
  const request = fields(data.get('request'))
  return {
    request: {
      directory: string(request.get('directory')),
      entry: string(request.get('entry')),
      ref: string(request.get('ref')),
      repository: string(request.get('repository')),
      ...(request.has('pythonVersion')
        ? { pythonVersion: string(request.get('pythonVersion')) }
        : {}),
      ...(request.has('scripts')
        ? { scripts: oneOf(request.get('scripts'), ['auto', 'run', 'skip']) }
        : {}),
    },
    sha: string(data.get('sha')),
    ...(data.has('script') ? { script: oneOf(data.get('script'), scriptStates) } : {}),
    ...(data.has('workspace') ? { workspace: string(data.get('workspace')) } : {}),
  }
}

function imageOf(value: unknown): FeedImage {
  const image = fields(value)
  return {
    ...(image.has('artifact') ? { artifact: oneOf(image.get('artifact'), artifactKinds) } : {}),
    components: number(image.get('components')),
    computed: boolean(image.get('computed')),
    coverage: coverageOf(image.get('coverage')),
    reference: string(image.get('reference')),
    service: string(image.get('service')),
    source: string(image.get('source')),
    unmatched: number(image.get('unmatched')),
  }
}

function repository(value: unknown): FeedRepository {
  const data = fields(value)
  return {
    artifactId: optional(data.get('artifactId'), number),
    ...(data.has('build') ? { build: buildOf(data.get('build')) } : {}),
    contract: optional(data.get('contract'), contractOf),
    importKind: optional(data.get('importKind'), (kind) => oneOf(kind, ['local', 'oci', 'mixed'])),
    ignores: array(data.get('ignores')).map((entry) => {
      const ignore = fields(entry)
      return {
        advisory: string(ignore.get('advisory')),
        matched: boolean(ignore.get('matched')),
        reason: optional(ignore.get('reason'), string),
      }
    }),
    imageError: optional(data.get('imageError'), string),
    imageState: imageStateOf(data.get('imageState')),
    images: array(data.get('images')).map((entry) => imageOf(entry)),
    lockfiles: lockfileCoverageOf(data.get('lockfiles')),
    matchError: optional(data.get('matchError'), string),
    matchedAt: optional(data.get('matchedAt'), number),
    position: optional(data.get('position'), positionOf),
    repository: string(data.get('repository')),
    scannedAt: optional(data.get('scannedAt'), number),
    unresolved: number(data.get('unresolved')),
  }
}

function parseFindingsFeed(value: unknown): FindingsFeed {
  const data = fields(value)
  return {
    findings: array(data.get('findings')).map((entry) => finding(entry)),
    repositories: array(data.get('repositories')).map((entry) => repository(entry)),
    selection: parseSelection(data.get('selection')),
  }
}

export { parseFindingsFeed, severities }
export type {
  ArtifactKind,
  BuildRequest,
  FeedFinding,
  FeedImage,
  FeedRepository,
  FindingsFeed,
  RepositoryBuild,
}
