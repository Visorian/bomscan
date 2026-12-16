/*
 * One refresh: reads each selected repository's lockfiles and image artifact, keeps the lockfiles
 * of the build its images come from, then matches every stored inventory against OSV. Collection
 * downloads only what changed, so a refresh without a new commit or artifact costs metadata
 * requests; matching always runs, so advisories published since appear without a commit or CI run.
 */
import type { Database } from '@tursodatabase/database'

import { isImportStorageKey } from '../shared/import-keys.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import type { BunTool } from './bun-audit.ts'
import { auditAll } from './bun-audits.ts'
import type { AuditReport } from './bun-audits.ts'
import type { ComputedEngine } from './computed-engine.ts'
import { executePendingComputed, prepareComputed, prepareImages } from './computed-sboms.ts'
import type { ComputedReport, ImagesTarget } from './computed-sboms.ts'
import { matchRepository, storedRepositories } from './findings.ts'
import type { MatchState } from './findings.ts'
import type { GitHubConnection } from './github-connect-data.ts'
import { GitHub } from './github.ts'
import type { PublicToken } from './github.ts'
import type { Contract } from './image-artifacts.ts'
import { imageInventory, saveImageRead } from './image-inventory.ts'
import type { ArtifactOutcome } from './image-inventory.ts'
import { branchHead, githubFor, recordBuiltCommit, refreshAt } from './lockfile-collector.ts'
import type { BuiltReport, RepositoryReport } from './lockfile-collector.ts'
import { saveLockfileRead } from './lockfile-coverage.ts'
import { collectGarbage } from './lockfile-store.ts'
import { OSV_SCANNER } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { selectedRepositories, selects } from './repository-selection.ts'
import { pruneRepositories } from './repository-store.ts'
import { refreshSecurityBranch } from './security-fixes.ts'
import type { SecurityBranchReport } from './security-fixes.ts'

type Trigger = 'api' | 'schedule'

const HOUR = 3_600_000
const DEFAULT_HOURS = 6
// setInterval takes at most a signed 32-bit number of milliseconds.
const MAX_INTERVAL = 2_147_483_647
// Short operations can start and finish between two polls. Bound the activity sent on each poll.
const RECENT_STEPS = 20
const OFF: ComputedReport = { problem: null, status: 'off' }

/** What a refresh read of one repository from GitHub; whatever it couldn't read stays stored. */
interface CollectReport {
  readonly repository: string
  readonly branch: string | null
  readonly commit: string | null
  /** Why the repository's default branch couldn't be read at all. */
  readonly problem: string | null
  readonly lockfiles: RepositoryReport | null
  readonly images: {
    readonly contract: Contract | null
    readonly artifactId: number | null
    readonly error: string | null
    readonly stale: boolean
    /** What happened to the selected source for this repository. */
    readonly computed: ComputedReport
  } | null
  /** The lockfiles at the commit the images were built from. */
  readonly build: BuiltReport | null
  /** The shared workflow's `security-fixes/bun` branch, for each bun.lock it covers. */
  readonly securityBranches: readonly SecurityBranchReport[] | null
}

interface RefreshRun {
  readonly trigger: Trigger
  readonly startedAt: number
  /** Omitted for a refresh of the whole selection and all imports. */
  readonly repository?: string
}

/** The foreground worker. Dockerfile builds run independently, so they have their own status. */
interface RefreshActivity {
  readonly step: string
  readonly repository?: string
  readonly current?: number
  readonly total?: number
}

type Progress = (activity: RefreshActivity | null) => void

interface RefreshReport extends RefreshRun {
  readonly finishedAt: number
  /** Why GitHub wasn't read, such as no saved connection; stored inventories are matched anyway. */
  readonly problem: string | null
  /** Selected owners and repositories the connection can't read now. */
  readonly unavailable: readonly string[]
  readonly collected: readonly CollectReport[]
  readonly matched: readonly MatchState[]
  /** Bun's remediation plan for each stored bun.lock; empty when no Bun was provided. */
  readonly audited: readonly AuditReport[]
}

/** Where a refresh reads its connection, selection and scanner from. */
interface RefreshSources {
  readonly database: Database
  readonly settings: {
    readonly configured: () => boolean
    readonly publicToken: PublicToken
    readonly connection: () => GitHubConnection
    readonly selection: () => RepositorySelection
  }
  readonly scanner: () => Promise<OsvScanner>
  /** The Bun that plans bun.lock fixes; without one, no plan is made. */
  readonly bun?: () => Promise<BunTool>
  /** The engine that computes image SBOMs; without one, a repository that enables them fails. */
  readonly engine?: ComputedEngine
  readonly request?: typeof fetch
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

async function inOrder<T, R>(
  items: readonly T[],
  map: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  return await items.reduce<Promise<R[]>>(
    async (done, item, index) => [...(await done), await map(item, index)],
    Promise.resolve([]),
  )
}

/** The report of a repository that wasn't collected, saying why. */
function uncollected(repository: string, problem: string): CollectReport {
  return {
    branch: null,
    build: null,
    commit: null,
    images: null,
    lockfiles: null,
    problem,
    repository,
    securityBranches: null,
  }
}

async function finishCollectedRepository(
  database: Database,
  github: GitHub,
  scanner: OsvScanner | Error,
  repository: string,
  branch: string,
  commit: string,
  lockfiles: RepositoryReport | null,
  securityBranches: readonly SecurityBranchReport[] | null,
  computed: ComputedReport,
  signal: AbortSignal | undefined,
  step: (description: string) => void,
): Promise<CollectReport> {
  const state = await imageInventory(database, repository)
  const built = state.inventory?.build?.sha ?? null
  if (built !== null && !(scanner instanceof Error)) {
    step('Reading lockfiles at the image commit')
  }
  const build =
    built === null || scanner instanceof Error
      ? null
      : await recordBuiltCommit(
          { database, github, scanner, signal },
          repository,
          built,
          lockfiles,
        ).catch((error: unknown): BuiltReport => ({
          commit: built,
          problem: message(error),
          status: 'unknown',
        }))
  return {
    branch,
    build,
    commit,
    images: {
      artifactId: state.inventory?.artifactId ?? null,
      computed,
      contract: state.inventory?.contract ?? null,
      error: state.error,
      stale: state.stale,
    },
    lockfiles,
    problem: null,
    repository,
    securityBranches,
  }
}

async function matchOne(
  database: Database,
  scanner: OsvScanner | Error,
  repository: string,
  signal?: AbortSignal,
): Promise<MatchState> {
  return await matchRepository(database, scanner, repository, undefined, signal).catch(
    (error: unknown): MatchState => ({
      attemptedAt: Date.now(),
      error: message(error),
      matchedAt: null,
      repository,
      scanner: null,
      summary: null,
    }),
  )
}

/** A repository whose computed SBOMs need a build, for the refresh's build worker. */
interface QueuedBuild {
  readonly target: ImagesTarget
  readonly artifact: ArtifactOutcome
}

/**
 * Reads the fast GitHub inputs for one repository: its default branch, lockfiles, security
 * branches, and CI image artifact / computed-SBOM decision. Fast outcomes (including CI artifacts
 * and unchanged computed inventories) settle here so OSV matching runs immediately; a repository
 * that needs a build answers a provisional report and the build to queue, without holding on to
 * the prepared build, which the worker prepares again right before it runs.
 */
async function collectRepository(
  database: Database,
  github: GitHub,
  scanner: OsvScanner | Error,
  repository: string,
  engine: ComputedEngine | null,
  signal: AbortSignal | undefined,
  step: (description: string) => void,
): Promise<{ readonly report: CollectReport; readonly build: QueuedBuild | null }> {
  step('Checking the default branch on GitHub')
  let head: Awaited<ReturnType<typeof branchHead>>
  try {
    head = await branchHead(github, repository)
  } catch (error) {
    await saveLockfileRead(database, repository, message(error))
    if (github.anonymous) {
      await saveImageRead(database, repository, message(error))
    }
    return { build: null, report: uncollected(repository, message(error)) }
  }
  const failed = (problem: string): RepositoryReport => ({
    branch: head.branch,
    commit: head.commit,
    lockfiles: [],
    problem,
    repository,
    status: 'failed',
  })
  step('Checking GitHub lockfiles')
  const lockfiles =
    scanner instanceof Error
      ? failed(scanner.message)
      : await refreshAt(
          { database, github, scanner, signal, step },
          repository,
          head.branch,
          head,
        ).catch((error: unknown) => {
          // A cancelled collection says nothing about the repository, so its last outcome stays.
          signal?.throwIfAborted()
          return failed(message(error))
        })
  await saveLockfileRead(
    database,
    repository,
    lockfiles.status === 'failed' ? lockfiles.problem : null,
  )
  step('Checking security fixes on GitHub')
  const securityBranches =
    scanner instanceof Error
      ? null
      : await refreshSecurityBranch({ database, github, scanner, signal }, repository)
  // After the lockfiles, whose tree listing names the Dockerfiles a computation builds.
  const target: ImagesTarget = { branch: head.branch, commit: head.commit, repository }
  step('Checking Dockerfile settings')
  const prepared = await prepareImages(database, github, engine, target, lockfiles.problem, step)
  if (prepared.pending !== null && engine !== null) {
    return {
      build: { artifact: prepared.artifact, target },
      report: {
        branch: head.branch,
        build: null,
        commit: head.commit,
        images: null,
        lockfiles,
        problem: null,
        repository,
        securityBranches,
      },
    }
  }
  const report = await finishCollectedRepository(
    database,
    github,
    scanner,
    repository,
    head.branch,
    head.commit,
    lockfiles,
    securityBranches,
    prepared.computed ?? OFF,
    signal,
    step,
  )
  return { build: null, report }
}

/** Which stored repositories a refresh matches and plans fixes for. */
type Scope = (repository: string) => boolean

/** Matches every repository with a stored inventory in scope, in turn; one failing stops none. */
async function matchAll(
  database: Database,
  scanner: OsvScanner | Error,
  inScope: Scope,
  progress?: Progress,
): Promise<MatchState[]> {
  const stored = (await storedRepositories(database)).filter((repository) => inScope(repository))
  return await inOrder(stored, async (repository, index) => {
    progress?.({
      step: 'Matching packages against OSV',
      repository,
      current: index + 1,
      total: stored.length,
    })
    return await matchOne(database, scanner, repository)
  })
}

/** Bun's plans for every stored bun.lock in scope, when a Bun was provided. */
async function auditWith(
  database: Database,
  bun: BunTool | Error | null,
  inScope: Scope,
  progress?: Progress,
): Promise<AuditReport[]> {
  return bun === null
    ? []
    : await auditAll(database, bun, inScope, (repository, path) => {
        progress?.({ step: `Planning fixes for ${path} with Bun`, repository })
      })
}

/**
 * Collects the given repositories from GitHub one at a time, letting lockfile collection and OSV
 * matching go on while one worker runs the computed builds, first in, first out, one at a time.
 * A repository whose collection or build throws gets a report entry with the problem, and the
 * others go on. Every build this refresh queued finishes, or is skipped or cleaned up on
 * cancellation, before this function settles, and newly saved image inventories and build
 * lockfiles are matched by then. Lockfile contents nothing refers to any more are dropped once,
 * after the builds, also when the refresh fails; a cancelled one leaves them to the next.
 */
async function refreshRepositories(
  database: Database,
  client: GitHub | ((repository: string) => GitHub),
  scanner: OsvScanner | Error,
  repositories: readonly string[],
  bun: BunTool | Error | null = null,
  inScope: Scope = () => true,
  engine: ComputedEngine | null = null,
  signal?: AbortSignal,
  progress?: Progress,
): Promise<Pick<RefreshReport, 'audited' | 'collected' | 'matched'>> {
  const aborted = (): boolean => signal?.aborted === true
  const collected: CollectReport[] = []
  const matched = new Map<string, MatchState>()
  const building = new Set<string>()
  let builds: Promise<void> = Promise.resolve()

  const matchStored = async (
    repository: string,
    step: (description: string) => void,
  ): Promise<void> => {
    if (!inScope(repository) || aborted()) {
      return
    }
    if ((await storedRepositories(database)).includes(repository)) {
      step('Matching packages against OSV')
      matched.set(repository, await matchOne(database, scanner, repository, signal))
    }
  }

  // Prepares, runs and finalizes one queued build; preparing it now keeps `covers()` current.
  const build = async (
    index: number,
    { artifact, target }: QueuedBuild,
    github: GitHub,
  ): Promise<void> => {
    const provisional = collected[index]
    if (engine === null || provisional === undefined || aborted()) {
      return
    }
    const step = (description: string): void =>
      engine.onBuild?.(`${description} for ${target.repository}`)
    try {
      step('Preparing bomscan-engine')
      const before = await imageInventory(database, target.repository)
      const prepared = await prepareComputed(database, github, engine, target, before, artifact)
      const computed =
        prepared.pending === null
          ? (prepared.computed ?? OFF)
          : await executePendingComputed(database, github, engine, prepared.pending, signal)
      if (aborted()) {
        return
      }
      collected[index] = await finishCollectedRepository(
        database,
        github,
        scanner,
        target.repository,
        target.branch,
        target.commit,
        provisional.lockfiles,
        provisional.securityBranches,
        computed,
        signal,
        step,
      )
      await matchStored(target.repository, step)
    } catch (error) {
      collected[index] = { ...provisional, problem: message(error) }
    } finally {
      engine.onBuild?.(null)
    }
  }

  const collect = async (repository: string, index: number): Promise<void> => {
    signal?.throwIfAborted()
    const step = (description: string): void =>
      progress?.({ repository, step: description, current: index + 1, total: repositories.length })
    const github = typeof client === 'function' ? client(repository) : client
    let outcome: Awaited<ReturnType<typeof collectRepository>>
    try {
      outcome = await collectRepository(database, github, scanner, repository, engine, signal, step)
    } catch (error) {
      // One repository failing stops none; what is stored of it is matched with the rest.
      collected[index] = uncollected(repository, message(error))
      return
    }
    collected[index] = outcome.report
    const queued = outcome.build
    if (queued === null) {
      await matchStored(repository, step)
      return
    }
    building.add(repository)
    const previous = builds
    builds = (async (): Promise<void> => {
      await previous
      await build(index, queued, github)
    })()
  }

  try {
    await inOrder(repositories, collect)
    // Match the stored repositories in scope that wait on no build before waiting on the builds.
    const ready = (await storedRepositories(database)).filter(
      (repository) => inScope(repository) && !matched.has(repository) && !building.has(repository),
    )
    await inOrder(ready, async (repository) => {
      signal?.throwIfAborted()
      progress?.({ step: 'Matching stored packages against OSV', repository })
      matched.set(repository, await matchOne(database, scanner, repository, signal))
    })
  } finally {
    progress?.(null)
    await builds
    // Once no build can be between a content check and the write that refers to it.
    if (!aborted()) {
      await collectGarbage(database)
    }
  }
  signal?.throwIfAborted()

  const stored = (await storedRepositories(database)).filter((repository) => inScope(repository))
  return {
    audited: await auditWith(database, bun, inScope, progress),
    collected,
    matched: await inOrder(stored, async (repository) => {
      signal?.throwIfAborted()
      const state = matched.get(repository)
      if (state !== undefined) {
        return state
      }
      progress?.({ step: 'Matching packages against OSV', repository })
      return await matchOne(database, scanner, repository, signal)
    }),
  }
}

/**
 * The selected repositories the connection can read now, a client for them, and which stored
 * repositories stay: those, and the selected ones of owners whose repositories couldn't be listed.
 */
async function connect(
  sources: RefreshSources,
  selection: RepositorySelection,
  target?: string,
): Promise<
  | {
      readonly github: GitHub
      readonly repositories: readonly string[]
      readonly unavailable: readonly string[]
      readonly keep: Scope
    }
  | { readonly problem: string | null }
> {
  const { settings, request = fetch } = sources
  if (target !== undefined && selection.publicRepositories?.includes(target) === true) {
    return { problem: null }
  }
  if (
    (selection.publicRepositories?.length ?? 0) > 0 &&
    selection.owners.length === 0 &&
    selection.repositories.length === 0
  ) {
    return { problem: null }
  }
  if (!settings.configured()) {
    return { problem: 'GitHub is not connected.' }
  }
  try {
    const connection = settings.connection()
    // A single pick already came from the selection. Only a full refresh needs the catalog.
    const resolved =
      target === undefined
        ? await selectedRepositories(connection, selection, request)
        : { repositories: [target], unavailable: [], unread: [] }
    const current = new Set(resolved.repositories.map((name) => name.toLowerCase()))
    const unread = new Set(resolved.unread)
    const keep = (repository: string): boolean => {
      const name = repository.toLowerCase()
      return (
        current.has(name) ||
        (selects(selection, repository) && unread.has(name.slice(0, name.indexOf('/'))))
      )
    }
    return {
      github: githubFor(connection, request),
      keep,
      repositories: resolved.repositories,
      unavailable: resolved.unavailable,
    }
  } catch (error) {
    return { problem: message(error) }
  }
}

/**
 * Collects and matches the selection or one named repository. Only a full refresh with a
 * readable catalog can remove stored repositories outside the selection. `signal`
 * stops its computed SBOM builds, a running osv-scanner and the repositories still to collect;
 * that throws.
 */
async function refresh(
  sources: RefreshSources,
  trigger: Trigger | RefreshRun,
  signal?: AbortSignal,
  progress?: Progress,
): Promise<RefreshReport> {
  const run: RefreshRun = typeof trigger === 'string' ? { startedAt: Date.now(), trigger } : trigger
  const target = run.repository
  const { database } = sources
  const selection = sources.settings.selection()
  const importOnly = target !== undefined && isImportStorageKey(target)
  if (target !== undefined && !importOnly && !selects(selection, target)) {
    throw new Error('This repository is no longer selected.')
  }
  const requested: Scope = (name) => target === undefined || name === target
  const publicNames = new Set(selection.publicRepositories?.filter(requested))
  progress?.({ step: 'Preparing OSV-Scanner' })
  // The tool checks and repository selection use independent resources. Overlap the
  // first scanner download with GitHub discovery on an empty browser profile.
  const [scanner, bun, connected] = await Promise.all([
    sources
      .scanner()
      .catch((error: unknown) => new Error(`osv-scanner is unavailable: ${message(error)}`)),
    importOnly
      ? null
      : (sources
          .bun?.()
          .catch((error: unknown) => new Error(`Bun is unavailable: ${message(error)}`)) ?? null),
    importOnly ? { problem: null } : connect(sources, selection, target),
  ])
  if ('problem' in connected && publicNames.size === 0) {
    const inScope: Scope = (repository) =>
      requested(repository) && (isImportStorageKey(repository) || selects(selection, repository))
    if (importOnly) {
      progress?.({ step: 'Matching the stored SBOM against OSV', repository: target })
    }
    const matched = importOnly
      ? [await matchOne(database, scanner, target, signal)]
      : await matchAll(database, scanner, inScope, progress)
    return {
      ...run,
      audited: await auditWith(database, bun, inScope, progress),
      collected: [],
      finishedAt: Date.now(),
      matched,
      problem: connected.problem,
      unavailable: [],
    }
  }
  // Public picks always use the restricted reader, including when a PAT supplies the API quota.
  const catalog = 'problem' in connected ? null : connected
  const problem = 'problem' in connected ? connected.problem : null
  const publicGitHub = new GitHub(
    { auth: 'public', publicToken: sources.settings.publicToken },
    sources.request,
  )
  const keepOrImported: Scope = (repository) =>
    requested(repository) &&
    (isImportStorageKey(repository) ||
      publicNames.has(repository.toLowerCase()) ||
      (catalog?.keep(repository) ?? selects(selection, repository)))
  try {
    if (target === undefined && problem === null) {
      await pruneRepositories(database, keepOrImported)
    }
    const result = await refreshRepositories(
      database,
      (name) => (publicNames.has(name) || catalog === null ? publicGitHub : catalog.github),
      scanner,
      [...new Set([...(catalog?.repositories ?? []), ...publicNames])],
      bun,
      keepOrImported,
      sources.engine ?? null,
      signal,
      progress,
    )
    return {
      ...run,
      ...result,
      finishedAt: Date.now(),
      problem,
      unavailable: catalog?.unavailable ?? [],
    }
  } finally {
    catalog?.github.close()
    publicGitHub.close()
  }
}

/** Whether a refresh runs now, and the last one that finished. */
interface RefreshStatus {
  readonly scanner: { readonly version: string; readonly browser: boolean }
  readonly recent: readonly (RefreshActivity & { readonly at: number })[]
  readonly running:
    | (RefreshRun & { readonly activity: RefreshActivity | null; readonly building?: string })
    | null
  readonly last: RefreshReport | null
}

/** Runs refreshes one at a time, on request and on a schedule. */
class Refresher {
  readonly #sources: RefreshSources
  #running: {
    info: RefreshRun
    done: Promise<RefreshReport>
    stop: AbortController
  } | null = null
  #building: string | null = null
  #activity: RefreshActivity | null = null
  #recent: RefreshStatus['recent'] = []
  #last: RefreshReport | null = null
  #timer: ReturnType<typeof setInterval> | null = null

  public constructor(sources: RefreshSources) {
    const engine = sources.engine
    this.#sources =
      engine === undefined
        ? sources
        : {
            ...sources,
            engine: {
              ...engine,
              onBuild: (description) => {
                this.#building = description
                if (description !== null) {
                  this.#record({ step: description })
                }
                engine.onBuild?.(description)
              },
            },
          }
  }

  #record(activity: RefreshActivity): void {
    this.#recent = [{ ...activity, at: Date.now() }, ...this.#recent].slice(0, RECENT_STEPS)
  }

  /** Starts a refresh unless one is running; answers whether it started one. */
  public start(trigger: Trigger, repository?: string): boolean {
    if (this.#running !== null) {
      return false
    }
    this.#recent = []
    const info = {
      startedAt: Date.now(),
      trigger,
      ...(repository === undefined ? {} : { repository }),
    }
    const stop = new AbortController()
    const run = async (): Promise<RefreshReport> => {
      let report: RefreshReport
      try {
        report = await refresh(this.#sources, info, stop.signal, (activity) => {
          this.#activity = activity
          if (activity !== null) {
            this.#record(activity)
          }
        })
      } catch (error) {
        report = {
          ...info,
          audited: [],
          collected: [],
          finishedAt: Date.now(),
          matched: [],
          problem: message(error),
          unavailable: [],
        }
      }
      this.#last = report
      this.#activity = null
      this.#building = null
      this.#running = null
      return report
    }
    this.#running = { done: run(), info, stop }
    return true
  }

  /** The running refresh's report once it finishes, or the last one when none runs. */
  public async settled(): Promise<RefreshReport | null> {
    return this.#running === null ? this.#last : await this.#running.done
  }

  public status(): RefreshStatus {
    const running = this.#running
    return {
      scanner: {
        version: OSV_SCANNER.version,
        browser: this.#sources.engine?.browserGuest !== undefined,
      },
      last: this.#last,
      recent: this.#recent,
      running:
        running === null
          ? null
          : {
              ...running.info,
              activity: this.#activity,
              ...(this.#building === null ? {} : { building: this.#building }),
            },
    }
  }

  /** Refreshes every `interval` milliseconds, skipping a turn while one still runs. */
  public schedule(interval: number): void {
    this.#timer = setInterval(() => {
      this.start('schedule')
    }, interval)
    this.#timer.unref()
  }

  /** Stops the schedule and a running refresh, and waits until that one has stopped. */
  public async close(): Promise<void> {
    if (this.#timer !== null) {
      clearInterval(this.#timer)
    }
    this.#running?.stop.abort()
    await this.settled()
  }
}

/**
 * The schedule's interval in milliseconds from BOMSCAN_REFRESH_HOURS: every 6 hours when unset,
 * none for 0. Anything else that isn't a positive number fails with the value as given.
 */
function refreshInterval(value?: string): number | null {
  if (value === undefined) {
    return DEFAULT_HOURS * HOUR
  }
  const hours = Number(value)
  if (value.trim() === '' || !Number.isFinite(hours) || hours < 0 || hours * HOUR > MAX_INTERVAL) {
    throw new Error(
      `BOMSCAN_REFRESH_HOURS must be a number of hours up to ${Math.floor(MAX_INTERVAL / HOUR)}, or 0 for no schedule, got ${JSON.stringify(value)}.`,
    )
  }
  return hours === 0 ? null : hours * HOUR
}

export { Refresher, refresh, refreshInterval, refreshRepositories }
export type {
  CollectReport,
  RefreshActivity,
  RefreshReport,
  RefreshSources,
  RefreshStatus,
  Trigger,
}
