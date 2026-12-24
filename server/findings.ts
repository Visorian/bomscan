/*
 * Matches each repository's stored inventories against OSV with the pinned osv-scanner, and keeps
 * the findings: one per advisory group and package version, linked to every lockfile and image
 * that has the package. Matching reads nothing from GitHub; a run that fails keeps the findings of
 * the last one that succeeded.
 */
import { posix } from 'node:path'

import type { Database, Transaction } from '@tursodatabase/database'
import {
  extractNodeRuntimes,
  findingKey,
  matchPackages,
  normalizeSbomForOsv,
} from '@visorian/bomscan-matching'
import type {
  Finding,
  FindingLocation,
  ImageInput,
  LockfileInput,
  NodeAdvisory,
  UnmatchedComponent,
} from '@visorian/bomscan-matching'

import { advisoryUrl, parseRanges } from '../packages/matching/src/osv-findings.ts'
import { severities } from '../shared/findings-model.ts'
import { importTargetName, isImportStorageKey } from '../shared/import-keys.ts'
import { array, fields, nullable, number, oneOf, optional, parse, string } from '../shared/json.ts'
import { auditIgnores } from './audit-ignores.ts'
import { bunPeers } from './bun-lock.ts'
import { imageInventory, storedSbom } from './image-inventory.ts'
import {
  blobText,
  contentPackages,
  lockfileContext,
  repositorySnapshots,
  workflowTexts,
} from './lockfile-store.ts'
import type { LockfileSnapshot } from './lockfile-store.ts'
import { cachedNodeAdvisories } from './node-advisories.ts'
import { npmPeers } from './npm-lock.ts'
import { matchFiles, OSV_SCANNER } from './osv-scanner.ts'
import type { MatchFile, OsvScanner } from './osv-scanner.ts'
import { pnpmPeers } from './pnpm-lock.ts'

// The origin every stored finding has; the column once told imported findings apart.
const ORIGIN = 'match'

interface StoredFinding extends Finding {
  /** CI's `bun audit --ignore` of one of the group's ids, for a finding in a bun.lock. */
  readonly ignored: { readonly advisory: string; readonly reason: string | null } | null
}

interface MatchSummary {
  readonly lockfiles: number
  readonly images: number
  /** Packages the scanner reported across all files, duplicates included. */
  readonly packages: number
  readonly findings: number
  readonly unresolved: readonly UnmatchedComponent[]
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

/** The default branch's readable lockfiles, each at its repository path. */
async function lockfileInputs(
  database: Database,
  repository: string,
): Promise<(LockfileInput & MatchFile)[]> {
  const snapshots = [...(await repositorySnapshots(database, repository)).values()]
  const inputs = await Promise.all(
    snapshots.map(async (snapshot): Promise<(LockfileInput & MatchFile) | null> => {
      const content = snapshot.blobSha === null ? null : await blobText(database, snapshot.blobSha)
      if (snapshot.blobSha === null || content === null) {
        return null
      }
      const name = posix.basename(snapshot.path)
      return {
        content,
        lockfile: snapshot.path,
        packages: await contentPackages(database, snapshot.blobSha, name),
        path: posix.join(LOCKFILES, snapshot.path),
        peers: await installedPeers(database, snapshot, content),
      }
    }),
  )
  return inputs.filter((input) => input !== null)
}

/** The SBOM of each stored image, normalized for the scanner. */
async function imageInputs(
  database: Database,
  repository: string,
): Promise<(ImageInput & MatchFile)[]> {
  const { inventory } = await imageInventory(database, repository)
  return await Promise.all(
    (inventory?.images ?? []).map(async (image, index): Promise<ImageInput & MatchFile> => {
      const sbom = await storedSbom(database, repository, image.service)
      return {
        content: JSON.stringify(normalizeSbomForOsv(sbom)),
        // OSV-Scanner reads a CycloneDX document by its `.cdx.json` name.
        path: posix.join(IMAGES, `${index}.cdx.json`),
        sbom,
        service: image.service,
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

/**
 * The Node.js advisories for these images, which are read only when one of them ships Node.js.
 * Undefined when the scanner matches offline without any.
 */
async function nodeAdvisoriesFor(
  scanner: OsvScanner,
  images: readonly ImageInput[],
  signal?: AbortSignal,
): Promise<readonly NodeAdvisory[] | undefined> {
  if (scanner.nodeAdvisories === undefined && scanner.advisoryDatabase !== undefined) {
    return undefined
  }
  return extractNodeRuntimes(images).length === 0
    ? []
    : await (scanner.nodeAdvisories ?? cachedNodeAdvisories)(signal)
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
    if (scanner instanceof Error) {
      throw scanner
    }
    const osv = await matchFiles(scanner, [...lockfiles, ...images], signal)
    const nodeAdvisories = await nodeAdvisoriesFor(scanner, images, signal)
    const { findings, unmatched } = matchPackages({ images, lockfiles, nodeAdvisories, osv })
    const summary: MatchSummary = {
      findings: findings.length,
      images: images.length,
      lockfiles: lockfiles.length,
      packages: packageTotal(osv),
      unresolved: unmatched,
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

/** Forgets a repository's findings and match. Its inventory stays, so the next refresh matches it. */
async function resetFindings(database: Database, repository: string): Promise<void> {
  await database.batch(
    [
      ...replaceFindings(repository, []),
      { args: [repository], sql: 'DELETE FROM matches WHERE repository = ?' },
    ],
    'immediate',
  )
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

export { matchInputs, matchRepository, repositoryFindings, resetFindings, storedRepositories }
export type { MatchState, StoredFinding }
