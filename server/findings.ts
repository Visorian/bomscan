/*
 * Matches each repository's stored inventories against OSV with the pinned osv-scanner, and keeps
 * the findings: one per advisory group and package version, linked to every lockfile and image
 * that has the package. Matching reads nothing from GitHub; a run that fails keeps the findings of
 * the last one that succeeded.
 */
import { posix } from 'node:path'

import type { Database, Transaction } from '@tursodatabase/database'

import { severities } from '../shared/findings-model.ts'
import { importTargetName, isImportStorageKey } from '../shared/import-keys.ts'
import { array, fields, nullable, number, oneOf, optional, parse, string } from '../shared/json.ts'
import { advisoryUrl, findingKey, findingsOf, parseRanges } from '../shared/osv-findings.ts'
import type { Finding, FindingLocation, PackageIdentity } from '../shared/osv-findings.ts'
import { auditIgnores } from './audit-ignores.ts'
import { bunPeers } from './bun-lock.ts'
import type { Scope } from './bun-lock.ts'
import { imageInventory, storedSbom } from './image-inventory.ts'
import {
  blobText,
  contentPackages,
  lockfileContext,
  repositorySnapshots,
  workflowTexts,
} from './lockfile-store.ts'
import type { LockfileSnapshot } from './lockfile-store.ts'
import { cachedNodeAdvisories, extractNodeRuntimes, matchNodeRuntimes } from './node-advisories.ts'
import type { NodeAdvisory, NodeRuntime } from './node-advisories.ts'
import { npmPeers } from './npm-lock.ts'
import { normalizeSbomForOsv } from './osv-sbom.ts'
import { matchFiles, OSV_SCANNER } from './osv-scanner.ts'
import type { MatchFile, OsvScanner } from './osv-scanner.ts'
import { nodeRuntimeVersion } from './package-identity.ts'
import { pnpmPeers } from './pnpm-lock.ts'

// The origin every stored finding has; the column once told imported findings apart.
const ORIGIN = 'match'

interface StoredFinding extends Finding {
  /** CI's `bun audit --ignore` of one of the group's ids, for a finding in a bun.lock. */
  readonly ignored: { readonly advisory: string; readonly reason: string | null } | null
}

/** A package of an image's SBOM that OSV can't match. */
interface Unresolved {
  readonly service: string
  readonly name: string
  readonly version: string | null
  readonly reason: string
}

interface MatchSummary {
  readonly lockfiles: number
  readonly images: number
  /** Packages the scanner reported across all files, duplicates included. */
  readonly packages: number
  readonly findings: number
  readonly unresolved: readonly Unresolved[]
}

/** The outcome of a repository's matching. */
interface MatchState {
  readonly repository: string
  readonly attemptedAt: number | null
  /** When the stored findings were matched; null before the first match that succeeded. */
  readonly matchedAt: number | null
  readonly scanner: string | null
  /** Why the last attempt failed; the findings of the last success stay. */
  readonly error: string | null
  readonly summary: MatchSummary | null
}

/** One file given to the scanner, and where its findings belong. */
interface Input extends MatchFile {
  readonly location: Omit<FindingLocation, 'scope'>
  /** For an image input, Node.js runtime components extracted from its stored CycloneDX SBOM. */
  readonly nodeRuntimes?: readonly NodeRuntime[]
  /** For a lockfile, its stored packages by `ecosystem name version`, to tell runtime from dev. */
  readonly scopes: ReadonlyMap<string, readonly (Scope | null)[]> | null
  readonly peers?: ReadonlySet<string>
}

async function installedPeers(
  database: Database,
  snapshot: LockfileSnapshot,
  content: string,
): Promise<ReadonlySet<string>> {
  switch (posix.basename(snapshot.path)) {
    case 'bun.lock': {
      return bunPeers(content)
    }
    case 'package-lock.json':
    case 'npm-shrinkwrap.json': {
      return npmPeers(content)
    }
    case 'pnpm-lock.yaml': {
      const context = await lockfileContext(database, snapshot.repository, snapshot.path)
      const root = posix.dirname(snapshot.path)
      const manifests = new Map(
        context.map((file) => [
          posix.relative(root, posix.dirname(file.path)) || '.',
          file.content,
        ]),
      )
      return pnpmPeers(content, manifests)
    }
    default: {
      return new Set()
    }
  }
}

const LOCKFILES = 'lockfiles'
const IMAGES = 'images'

function packageKey(ecosystem: string, name: string, version: string): string {
  return `${ecosystem} ${name} ${version}`
}

/** The default branch's readable lockfiles, each at its repository path. */
async function lockfileInputs(database: Database, repository: string): Promise<Input[]> {
  const snapshots = [...(await repositorySnapshots(database, repository)).values()]
  const inputs = await Promise.all(
    snapshots.map(async (snapshot): Promise<Input | null> => {
      const content = snapshot.blobSha === null ? null : await blobText(database, snapshot.blobSha)
      if (snapshot.blobSha === null || content === null) {
        return null
      }
      const name = posix.basename(snapshot.path)
      const packages = await contentPackages(database, snapshot.blobSha, name)
      const scopes = new Map<string, (Scope | null)[]>()
      for (const found of packages) {
        const key = packageKey(found.ecosystem, found.name, found.version)
        scopes.set(key, [...(scopes.get(key) ?? []), found.scope])
      }
      return {
        content,
        location: { kind: 'lockfile', path: snapshot.path },
        path: posix.join(LOCKFILES, snapshot.path),
        peers: await installedPeers(database, snapshot, content),
        scopes,
      }
    }),
  )
  return inputs.filter((input) => input !== null)
}

/** The SBOM of each stored image, normalized for the scanner. */
async function imageInputs(database: Database, repository: string): Promise<Input[]> {
  const { inventory } = await imageInventory(database, repository)
  return await Promise.all(
    (inventory?.images ?? []).map(async (image, index): Promise<Input> => {
      const sbom = await storedSbom(database, repository, image.service)
      return {
        content: JSON.stringify(normalizeSbomForOsv(sbom)),
        location: { kind: 'image', path: image.service },
        nodeRuntimes: extractNodeRuntimes([{ sbom, service: image.service }]),
        // OSV-Scanner reads a CycloneDX document by its `.cdx.json` name.
        path: posix.join(IMAGES, `${index}.cdx.json`),
        scopes: null,
      }
    }),
  )
}

/** The files a repository's match gives the scanner, at the paths its output names them by. */
async function matchInputs(database: Database, repository: string): Promise<MatchFile[]> {
  const inputs = [
    ...(await lockfileInputs(database, repository)),
    ...(await imageInputs(database, repository)),
  ]
  return inputs.map(({ content, path }) => ({ content, path }))
}

/** Where an input has a package; in a lockfile, runtime if any entry of it needs it to run. */
function locationIn(input: Input, identity: PackageIdentity): FindingLocation {
  const scopes =
    input.scopes?.get(packageKey(identity.ecosystem, identity.name, identity.version)) ?? []
  let scope: Scope | null = null
  if (scopes.includes('runtime')) {
    scope = 'runtime'
  } else if (scopes.includes('dev')) {
    scope = 'dev'
  }
  const peer =
    identity.ecosystem === 'npm' && input.peers?.has(`${identity.name}@${identity.version}`)
  return { ...input.location, ...(peer === true ? { peer: true } : {}), scope }
}

/** Resolves an osv-scanner source path, including `images/<n>.cdx.json:<occurrence>` paths. */
function inputForPath(byPath: ReadonlyMap<string, Input>, path: string): Input | undefined {
  const exact = byPath.get(path)
  if (exact !== undefined) {
    return exact
  }
  const colon = path.indexOf(':')
  if (colon === -1) {
    return undefined
  }
  const candidate = byPath.get(path.slice(0, colon))
  return candidate?.location.kind === 'image' ? candidate : undefined
}

/** Packages of an image's SBOM the scanner reported without an ecosystem, which neither OSV nor the Node.js matcher covers. */
function unmatchable(output: unknown, inputs: readonly Input[], matchNode: boolean): Unresolved[] {
  const byPath = new Map(inputs.map((input) => [input.path, input]))
  return array(fields(output).get('results') ?? []).flatMap((value) => {
    const result = fields(value)
    const input = inputForPath(byPath, string(fields(result.get('source')).get('path')))
    if (input?.location.kind !== 'image') {
      return []
    }
    return array(result.get('packages') ?? []).flatMap((entry) => {
      const found = fields(fields(entry).get('package'))
      const ecosystem = found.get('ecosystem')
      const version = found.get('version')
      if (typeof ecosystem === 'string' && ecosystem !== '') {
        return []
      }
      const purl = found.get('purl')
      if (matchNode && typeof purl === 'string' && nodeRuntimeVersion(purl) !== null) {
        return []
      }
      const name = string(found.get('name'))
      const versionText = typeof version === 'string' ? version : null
      return [
        {
          name,
          reason: 'OSV-Scanner gives it no ecosystem to match',
          service: input.location.path,
          version: versionText,
        },
      ]
    })
  })
}

async function resolveNodeAdvisories(
  scanner: OsvScanner,
  signal?: AbortSignal,
): Promise<readonly NodeAdvisory[]> {
  if (scanner.nodeAdvisories !== undefined) {
    return await scanner.nodeAdvisories(signal)
  }
  return await cachedNodeAdvisories(signal)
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

function packageTotal(output: unknown): number {
  return array(fields(output).get('results') ?? []).reduce<number>(
    (total, result) => total + array(fields(result).get('packages') ?? []).length,
    0,
  )
}

interface Statement {
  readonly sql: string
  readonly args: unknown[]
}

/** Statements that replace a repository's findings. */
function replaceFindings(repository: string, findings: readonly Finding[]): Statement[] {
  return [
    { args: [repository], sql: 'DELETE FROM finding_locations WHERE repository = ?' },
    { args: [repository], sql: 'DELETE FROM findings WHERE repository = ?' },
    ...findings.flatMap((finding) => {
      const identity = [
        repository,
        ORIGIN,
        finding.advisory,
        finding.ecosystem,
        finding.name,
        finding.version,
      ]
      return [
        {
          args: [
            ...identity,
            finding.purl,
            JSON.stringify(finding.ids),
            JSON.stringify(finding.cves),
            finding.severity,
            finding.summary,
            JSON.stringify(finding.fixed),
            finding.soleFix,
            finding.ranges === null ? null : JSON.stringify(finding.ranges),
          ],
          sql: 'INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        },
        ...finding.locations.map((location) => ({
          args: [
            ...identity,
            location.kind,
            location.path,
            location.scope,
            location.peer === true ? 1 : 0,
          ],
          sql: 'INSERT INTO finding_locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        })),
      ]
    }),
  ]
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/**
 * Snapshot of an imported target's generation (`imported_at` + `metadata`, which holds a unique
 * `importId` per replacement), or null if the target was deleted or is not an imported target.
 */
async function importGeneration(
  runner: Pick<Database, 'get'>,
  repository: string,
): Promise<string | null> {
  if (!isImportStorageKey(repository)) {
    return null
  }
  const row: unknown = await runner.get(
    'SELECT imported_at, metadata FROM imported_targets WHERE name = ?',
    importTargetName(repository),
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  const importedAt = number(data.get('imported_at'))
  const metadata = data.get('metadata')
  return `${importedAt}:${typeof metadata === 'string' ? metadata : ''}`
}

async function execStatements(
  transaction: Transaction,
  statements: readonly Statement[],
): Promise<void> {
  await statements.reduce<Promise<void>>(async (done, statement) => {
    await done
    await transaction.run(statement.sql, ...statement.args)
  }, Promise.resolve())
}

/**
 * Matches a repository's stored lockfiles and images against OSV in one scanner run, replacing its
 * findings. Without a scanner, or when reading its stored inventory or the run fails, the previous
 * findings stay and the error is recorded; other repositories are not affected. A run that `signal`
 * stops records nothing. For imported targets, writes (including error records) are guarded
 * atomically against the target's import generation so a concurrent re-import or deletion can
 * never be overwritten by an older scan.
 */
async function matchRepository(
  database: Database,
  scanner: OsvScanner | Error,
  repository: string,
  expectedImportGeneration?: string,
  signal?: AbortSignal,
): Promise<MatchState> {
  const attemptedAt = Date.now()
  const isImported = isImportStorageKey(repository)
  const expectedGeneration = isImported
    ? (expectedImportGeneration ?? (await importGeneration(database, repository)))
    : null
  if (isImported && expectedGeneration === null) {
    return await matchState(database, repository)
  }
  const writeGuarded = async (statements: readonly Statement[]): Promise<void> => {
    await database
      .transactionAsync(async (transaction) => {
        if (isImported) {
          const current = await importGeneration(transaction, repository)
          if (current !== expectedGeneration) {
            return
          }
        }
        await execStatements(transaction, statements)
      })
      .immediate()
  }
  try {
    const lockfiles = await lockfileInputs(database, repository)
    const images = await imageInputs(database, repository)
    const inputs = [...lockfiles, ...images]
    if (scanner instanceof Error) {
      throw scanner
    }
    const output = await matchFiles(scanner, inputs, signal)
    const byPath = new Map(inputs.map((input) => [input.path, input]))
    const osvFindings = findingsOf(output, (path, identity) => {
      const input = inputForPath(byPath, path)
      return input === undefined ? null : locationIn(input, identity)
    })
    const matchNode = scanner.nodeAdvisories !== undefined || scanner.advisoryDatabase === undefined
    const nodeRuntimes = matchNode ? images.flatMap((image) => image.nodeRuntimes ?? []) : []
    const nodeFindings =
      nodeRuntimes.length === 0
        ? []
        : matchNodeRuntimes(nodeRuntimes, await resolveNodeAdvisories(scanner, signal))
    const findings = mergeFindings(osvFindings, nodeFindings)
    const summary: MatchSummary = {
      findings: findings.length,
      images: images.length,
      lockfiles: lockfiles.length,
      packages: packageTotal(output),
      unresolved: unmatchable(output, images, matchNode),
    }
    await writeGuarded([
      ...replaceFindings(repository, findings),
      {
        args: [repository, attemptedAt, attemptedAt, OSV_SCANNER.version, JSON.stringify(summary)],
        sql: 'INSERT OR REPLACE INTO matches VALUES (?, ?, ?, ?, NULL, ?)',
      },
    ])
  } catch (error) {
    // A cancelled run says nothing about the repository, so what is stored of it stays.
    if (signal?.aborted !== true) {
      await writeGuarded([
        {
          args: [repository, attemptedAt, message(error)],
          sql: `INSERT INTO matches (repository, attempted_at, error) VALUES (?, ?, ?)
            ON CONFLICT (repository) DO UPDATE SET attempted_at = excluded.attempted_at,
              error = excluded.error`,
        },
      ])
    }
  }
  return await matchState(database, repository)
}

/** Every repository with a stored lockfile or image inventory. */
async function storedRepositories(database: Database): Promise<string[]> {
  const rows: unknown = await database.all(
    `SELECT repository FROM lockfile_repositories
     UNION SELECT repository FROM image_inventories ORDER BY repository`,
  )
  return array(rows).map((row) => string(fields(row).get('repository')))
}

async function matchState(database: Database, repository: string): Promise<MatchState> {
  const row: unknown = await database.get('SELECT * FROM matches WHERE repository = ?', repository)
  if (row === undefined) {
    return {
      attemptedAt: null,
      error: null,
      matchedAt: null,
      repository,
      scanner: null,
      summary: null,
    }
  }
  const data = fields(row)
  return {
    attemptedAt: number(data.get('attempted_at')),
    error: optional(data.get('error'), string),
    matchedAt: optional(data.get('matched_at'), number),
    repository,
    scanner: optional(data.get('scanner'), string),
    summary: optional(data.get('summary'), (summary) => summaryOf(parse(string(summary)))),
  }
}

function summaryOf(value: unknown): MatchSummary {
  const data = fields(value)
  return {
    findings: number(data.get('findings')),
    images: number(data.get('images')),
    lockfiles: number(data.get('lockfiles')),
    packages: number(data.get('packages')),
    unresolved: array(data.get('unresolved')).map((item) => {
      const entry = fields(item)
      return {
        name: string(entry.get('name')),
        reason: string(entry.get('reason')),
        service: string(entry.get('service')),
        version: optional(entry.get('version'), string),
      }
    }),
  }
}

function strings(value: unknown): string[] {
  return array(parse(string(value))).map((entry) => string(entry))
}

/** The `bun audit --ignore` that covers a finding: one of its ids, when a bun.lock has it. */
function ignoreOf(
  ignores: ReadonlyMap<string, string | null>,
  ids: readonly string[],
  locations: readonly FindingLocation[],
): StoredFinding['ignored'] {
  const inBunLock = locations.some(
    (location) => location.kind === 'lockfile' && posix.basename(location.path) === 'bun.lock',
  )
  const advisory = inBunLock ? ids.find((id) => ignores.has(id)) : undefined
  return advisory === undefined ? null : { advisory, reason: ignores.get(advisory) ?? null }
}

/** A repository's stored findings, with their locations and CI's ignores. */
async function findingsFrom(
  database: Database,
  repository: string,
  ignores: ReadonlyMap<string, string | null>,
): Promise<StoredFinding[]> {
  const rows: unknown = await database.all(
    'SELECT * FROM findings WHERE repository = ? ORDER BY ecosystem, name, version, advisory',
    repository,
  )
  const locationRows: unknown = await database.all(
    'SELECT * FROM finding_locations WHERE repository = ? ORDER BY kind, path',
    repository,
  )
  const locations = new Map<string, FindingLocation[]>()
  for (const value of array(locationRows)) {
    const data = fields(value)
    const key = findingKey({
      advisory: string(data.get('advisory')),
      ecosystem: string(data.get('ecosystem')),
      name: string(data.get('name')),
      version: string(data.get('version')),
    })
    const kind = data.get('kind') === 'image' ? 'image' : 'lockfile'
    locations.set(key, [
      ...(locations.get(key) ?? []),
      {
        kind,
        path: string(data.get('path')),
        ...(data.get('peer') === 1 ? { peer: true } : {}),
        scope: nullable(data.get('scope'), (scope) => oneOf(scope, ['runtime', 'dev'])),
      },
    ])
  }
  return array(rows).map((value) => {
    const data = fields(value)
    const advisory = string(data.get('advisory'))
    const ecosystem = string(data.get('ecosystem'))
    const name = string(data.get('name'))
    const version = string(data.get('version'))
    const found = locations.get(findingKey({ advisory, ecosystem, name, version })) ?? []
    const ids = strings(data.get('ids'))
    const purl = data.get('purl')
    const sole = data.get('sole_fix')
    const ranges = data.get('ranges')
    return {
      advisory,
      cves: strings(data.get('cves')),
      ecosystem,
      fixed: strings(data.get('fixed')),
      ids,
      ignored: ignoreOf(ignores, ids, found),
      locations: found,
      name,
      purl: typeof purl === 'string' ? purl : null,
      ranges: typeof ranges === 'string' ? parseRanges(parse(ranges)) : null,
      severity: oneOf(data.get('severity'), severities),
      soleFix: typeof sole === 'string' ? sole : null,
      summary: string(data.get('summary')),
      url: advisoryUrl(advisory, ecosystem),
      version,
    }
  })
}

/** An advisory CI ignores, and whether a finding in a bun.lock still has it. */
interface AuditIgnore {
  readonly advisory: string
  readonly reason: string | null
  readonly matched: boolean
}

/** What bomscan knows of a repository's vulnerabilities. */
interface RepositoryFindings {
  readonly match: MatchState
  /** The current match of its lockfiles and images. */
  readonly findings: readonly StoredFinding[]
  /** The `bun audit --ignore` advisories of its default branch's workflows. */
  readonly ignores: readonly AuditIgnore[]
}

/** A repository's findings, with CI's ignores marked and the ignores that match nothing. */
async function repositoryFindings(
  database: Database,
  repository: string,
): Promise<RepositoryFindings> {
  const ignores = auditIgnores(await workflowTexts(database, repository))
  const findings = await findingsFrom(database, repository, ignores)
  const used = new Set(findings.map((finding) => finding.ignored?.advisory))
  return {
    findings,
    ignores: [...ignores].map(([advisory, reason]) => ({
      advisory,
      matched: used.has(advisory),
      reason,
    })),
    match: await matchState(database, repository),
  }
}

export { matchInputs, matchRepository, matchState, repositoryFindings, storedRepositories }
export type { AuditIgnore, MatchState, MatchSummary, RepositoryFindings, StoredFinding, Unresolved }
