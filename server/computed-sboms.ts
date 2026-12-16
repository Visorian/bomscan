/*
 * Computed SBOMs: for a repository selected for a source scan, a refresh checks out the
 * default branch head, builds each enabled Dockerfile's final stage with the engine (native, or
 * inside an unkernel guest, as BOMSCAN_ENGINE_RUNTIME selects or `auto` picks) and
 * stores the result through the image inventory as a computed source, which the match then reads
 * like any other SBOM. CI takes precedence unless the user chose to build from source in the
 * browser. The switch is a setting per repository, off by default, and a
 * person can leave single Dockerfiles out. A failed collection, or a host the engine can't build
 * on, keeps the computed inventory stored before, marked stale.
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { array, fields, parse, string } from '../shared/json.ts'
import { checkoutCommit } from './build-context.ts'
import type { CheckedOut } from './build-context.ts'
import {
  chosenEngine,
  computedExecutable,
  computedPlatform,
  effectiveGoProxyDepCache,
  engineLabel,
  missingPrerequisites,
  toolIdentities,
} from './computed-engine.ts'
import type { ComputedEngine, EffectiveGoProxyDepCache, ToolIdentities } from './computed-engine.ts'
import { repositoryDockerfiles } from './dockerfiles.ts'
import type { Dockerfile } from './dockerfiles.ts'
import { collectInventory, collectInventoryBatch } from './engine.ts'
import type { InventoryResult } from './engine.ts'
import type { GitHub } from './github.ts'
import { COMPUTED, components } from './image-artifacts.ts'
import type { GuestRuntime, ImageInventory, InventoryImage } from './image-artifacts.ts'
import {
  imageInventory,
  refreshImageInventory,
  removeInventory,
  saveImageRead,
  saveInventory,
} from './image-inventory.ts'
import type { ArtifactOutcome, ImageInventoryState } from './image-inventory.ts'

const SHORT_SHA = 12

/**
 * A repository's switch: whether it computes SBOMs, the Dockerfiles a person left out, and those
 * built with their own directory as the build context instead of the repository root.
 */
interface ComputedChoice {
  readonly enabled: boolean
  readonly excluded: readonly string[]
  readonly directories: readonly string[]
}

/** A Dockerfile to build, with its build context relative to the repository root. */
interface BuildTarget extends Dockerfile {
  /** `.` for the repository root. */
  readonly context: string
}

/** What a refresh did about a repository's computed SBOMs. */
interface ComputedReport {
  /**
   * `ci` when a CI artifact or an inventory read from one decides, `off` when the switch is off or
   * enables no Dockerfile, `removed` when that removed a computed inventory, `unchanged` when the
   * stored one is from the same commit, Dockerfiles and tools.
   */
  readonly status: 'ci' | 'off' | 'removed' | 'unchanged' | 'computed' | 'failed'
  readonly problem: string | null
}

/** What a computation reads: the commit, the Dockerfiles, and the token for the checkout. */
interface ComputeRequest {
  readonly repository: string
  readonly commit: string
  readonly dockerfiles: readonly BuildTarget[]
  readonly token: string | null
  /** Build arguments for every Dockerfile; a refresh passes none, a replayed fixture its recorded ones. */
  readonly buildArgs?: Readonly<Record<string, string>>
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function paths(value: unknown): string[] {
  return array(parse(string(value))).map((path) => string(path))
}

function sortedJson(values: readonly string[]): string {
  return JSON.stringify([...new Set(values)].toSorted())
}

// Separate consent for running Dockerfiles even when the repository publishes an SBOM.
// Existing switches only authorized computation in the absence of a CI artifact.
const CI_FALLBACK = 1
const BROWSER_SOURCE = 2

function enabledMode(engine?: ComputedEngine | null): number {
  return engine?.browserGuest === undefined ? CI_FALLBACK : BROWSER_SOURCE
}

/** A repository's switch; off, with every Dockerfile at the root, until a person saves one. */
async function computedChoice(
  database: Database,
  repository: string,
  engine?: ComputedEngine | null,
): Promise<ComputedChoice> {
  const row: unknown = await database.get(
    'SELECT enabled, excluded, directories FROM computed_repositories WHERE repository = ?',
    repository,
  )
  if (row === undefined) {
    return { directories: [], enabled: false, excluded: [] }
  }
  const data = fields(row)
  return {
    directories: paths(data.get('directories')),
    enabled: data.get('enabled') === enabledMode(engine),
    excluded: paths(data.get('excluded')),
  }
}

/** Saves a repository's switch; turning it off keeps the Dockerfile choices for later. */
async function saveComputedChoice(
  database: Database,
  repository: string,
  choice: ComputedChoice,
  engine?: ComputedEngine | null,
): Promise<void> {
  await database.run(
    'INSERT OR REPLACE INTO computed_repositories VALUES (?, ?, ?, ?)',
    repository,
    choice.enabled ? enabledMode(engine) : 0,
    sortedJson(choice.excluded),
    sortedJson(choice.directories),
  )
}

/** The Dockerfiles a refresh computes, each with its build context: none while the switch is off. */
async function enabledDockerfiles(
  database: Database,
  repository: string,
  engine?: ComputedEngine | null,
): Promise<BuildTarget[]> {
  const choice = await computedChoice(database, repository, engine)
  if (!choice.enabled) {
    return []
  }
  const excluded = new Set(choice.excluded)
  const directories = new Set(choice.directories)
  return (await repositoryDockerfiles(database, repository))
    .filter((dockerfile) => !excluded.has(dockerfile.path))
    .map((dockerfile) => ({
      context: directories.has(dockerfile.path) ? posix.dirname(dockerfile.path) : '.',
      path: dockerfile.path,
      service: dockerfile.service,
    }))
}

/** Maps each item in turn: one build at a time, since each can take the host's memory. */
async function inOrder<T, R>(
  items: readonly T[],
  map: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  return await items.reduce<Promise<R[]>>(
    async (done, item, index) => [...(await done), await map(item, index)],
    Promise.resolve([]),
  )
}

/** One computed image: the engine's checked SBOM with how it was computed. */
function computedImage(
  dockerfile: BuildTarget,
  result: InventoryResult,
  checkout: CheckedOut,
  tools: ToolIdentities,
  depCacheGoproxy: EffectiveGoProxyDepCache | null = null,
  platform = 'linux/amd64',
): InventoryImage {
  const { receipt } = result
  if (receipt.kind !== 'build') {
    throw new Error(`${dockerfile.path}: the engine returned no reconstructed build.`)
  }
  const built = [receipt.platform.os, receipt.platform.architecture, receipt.platform.variant]
    .filter((part) => part !== undefined)
    .join('/')
  if (built !== platform) {
    throw new Error(`${dockerfile.path}: the engine built ${built}, not the requested ${platform}.`)
  }
  const sbom: unknown = parse(result.document)
  return {
    components: components(fields(sbom).get('components')),
    digest: null,
    provenance: {
      approach:
        tools.runtime === undefined
          ? 'bomscan-engine native build'
          : 'bomscan-engine unkernel build',
      commit: checkout.commit,
      context: dockerfile.context,
      depCacheGoproxy,
      dockerfile: dockerfile.path,
      engine: tools.engine,
      filesystemDigest: receipt.filesystemDigest,
      platform,
      receipt: parse(receipt.raw),
      ...(tools.runtime === undefined ? {} : { runtime: tools.runtime }),
      ...(tools.syft === undefined ? {} : { syft: tools.syft }),
      tags: checkout.tags,
      target: null,
    },
    reference: `${dockerfile.path}@${checkout.commit.slice(0, SHORT_SHA)}`,
    sbom,
    service: dockerfile.service,
    source: 'engine',
  }
}

/**
 * Builds each Dockerfile's final stage at the commit and catalogs it, as one inventory. The build
 * context is a fresh checkout in a temporary directory, removed afterwards, also when the engine's
 * signal or run limit stopped it. The checkout may take as long as one engine run. One failing
 * Dockerfile fails the whole computation, naming it.
 */
async function computeImages(
  given: ComputedEngine,
  request: ComputeRequest,
  tools: ToolIdentities,
): Promise<ImageInventory> {
  const engine = await chosenEngine(given)
  const { buildArgs, commit, repository } = request
  const args = buildArgs === undefined ? {} : { buildArgs }
  const platform = computedPlatform(engine)
  const builder = {
    ...engine,
    onTarget(index: number) {
      const file = request.dockerfiles[index]
      if (file !== undefined) {
        const total = request.dockerfiles.length
        const target = total === 1 ? file.path : `${file.path} (${index + 1} of ${total})`
        engine.onBuild?.(`Building ${repository} from ${target} with ${engineLabel(tools)}`)
      }
    },
    executable: computedExecutable(engine),
    // Pass an empty path when no Syft was verified, even if a binary appears after preflight.
    syft: tools.syft === undefined ? '' : engine.syft,
  }
  const work = await mkdtemp(join(tmpdir(), 'bomscan-computed-'))
  try {
    const context = join(work, 'source')
    const url = engine.remote?.(repository) ?? `https://github.com/${repository}.git`
    engine.onBuild?.(`Checking out ${repository}`)
    const checkout = await checkoutCommit(
      {
        cacheDirectory: engine.cache,
        commit,
        repository,
        timeout: engine.timeout,
        token: request.token,
        url,
        ...(engine.signal === undefined ? {} : { signal: engine.signal }),
      },
      context,
    )
    const depCache = effectiveGoProxyDepCache(engine.depCache, repository)
    const depCacheOptions =
      depCache === null
        ? {}
        : {
            depCacheGoproxyScope: depCache.scope,
            depCacheGoproxyUpstream: depCache.upstream,
          }
    if (request.dockerfiles.length === 1) {
      builder.onTarget(0)
    }
    const results =
      request.dockerfiles.length <= 1
        ? await inOrder(
            request.dockerfiles,
            async (dockerfile, index): Promise<InventoryResult> =>
              await collectInventory(
                {
                  output: join(work, `sbom-${index}`),
                  source: {
                    context: join(context, dockerfile.context),
                    dockerfile: posix.relative(dockerfile.context, dockerfile.path),
                    kind: 'build',
                    platform,
                    ...args,
                    ...depCacheOptions,
                  },
                },
                builder,
              ).catch((error: unknown) => {
                throw new Error(`${dockerfile.path}: ${message(error)}`, { cause: error })
              }),
          )
        : await collectInventoryBatch(
            {
              manifestPath: join(work, 'batch-manifest.json'),
              privateContexts: [
                ...new Set(
                  request.dockerfiles.map((dockerfile) => join(context, dockerfile.context)),
                ),
              ],
              ...depCacheOptions,
              targets: request.dockerfiles.map((dockerfile, index) => ({
                context: join(context, dockerfile.context),
                dockerfile: posix.relative(dockerfile.context, dockerfile.path),
                id: dockerfile.path,
                output: join(work, `sbom-${index}`),
                platform,
                ...args,
              })),
            },
            builder,
          )
    const images = request.dockerfiles.map((dockerfile, index) => {
      const result = results[index]
      if (result === undefined) {
        throw new Error(`${dockerfile.path}: the engine returned no inventory result.`)
      }
      return computedImage(dockerfile, result, checkout, tools, depCache, platform)
    })
    return {
      artifactId: null,
      build: { runId: null, runUrl: null, sha: commit },
      contract: COMPUTED,
      images,
      scannedAt: Date.now(),
    }
  } finally {
    engine.onBuild?.(null)
    await rm(work, { force: true, recursive: true })
  }
}

function sameDepCache(
  stored: EffectiveGoProxyDepCache | null | undefined,
  wanted: EffectiveGoProxyDepCache | null,
): boolean {
  const normalized = stored ?? null
  if (normalized === null || wanted === null) {
    return normalized === wanted
  }
  return normalized.scope === wanted.scope && normalized.upstream === wanted.upstream
}

/** Whether a stored build ran in the same guest, or natively like the current tools. */
function sameRuntime(stored: GuestRuntime | undefined, wanted: GuestRuntime | undefined): boolean {
  if (stored === undefined || wanted === undefined) {
    return stored === wanted
  }
  return (
    stored.sdk.version === wanted.sdk.version &&
    stored.kernel.sha256 === wanted.kernel.sha256 &&
    stored.distro.image === wanted.distro.image &&
    stored.distro.sha256 === wanted.distro.sha256
  )
}

/** Whether the stored computation already covers this commit, Dockerfiles, tools, runtime, and cache config. */
function covers(
  state: ImageInventoryState,
  commit: string,
  dockerfiles: readonly BuildTarget[],
  tools: ToolIdentities,
  depCache: EffectiveGoProxyDepCache | null,
): boolean {
  const images = state.inventory?.images ?? []
  const wanted = new Map(dockerfiles.map((dockerfile) => [dockerfile.path, dockerfile]))
  return (
    state.inventory?.contract === COMPUTED &&
    !state.stale &&
    images.length === wanted.size &&
    images.every((image) => {
      const { computed } = image
      return (
        computed?.commit === commit &&
        wanted.get(computed.dockerfile)?.service === image.service &&
        wanted.get(computed.dockerfile)?.context === computed.context &&
        computed.engine.sha256 === tools.engine.sha256 &&
        computed.syft?.sha256 === tools.syft?.sha256 &&
        sameRuntime(computed.runtime, tools.runtime) &&
        sameDepCache(computed.depCacheGoproxy, depCache)
      )
    })
  )
}

/** A repository to read at its default branch head. */
interface ImagesTarget {
  readonly repository: string
  readonly branch: string
  readonly commit: string
}

/** Records why the computation failed, keeping the stored inventory, which then counts as stale. */
async function failed(
  database: Database,
  repository: string,
  problem: string,
): Promise<ComputedReport> {
  const named = `${repository}: ${problem}`
  await saveImageRead(database, repository, named)
  return { problem: named, status: 'failed' }
}

/** A computed SBOM build that passed fast checks and is ready to run. */
interface PendingComputedBuild {
  readonly target: ImagesTarget
  readonly dockerfiles: readonly BuildTarget[]
  readonly tools: ToolIdentities
}

/** Whether a computed build is needed: a settled report, or the build to run. */
interface PreparedComputed {
  readonly computed: ComputedReport | null
  readonly pending: PendingComputedBuild | null
}

interface PreparedImages extends PreparedComputed {
  readonly artifact: ArtifactOutcome
}

/**
 * Decides a repository's computed SBOMs once its CI artifact was looked for, from the image state
 * read before that: the fast outcomes (`ci`, `off`, `removed`, `unchanged`, or missing
 * prerequisites) settle here, and only a build that has to run returns `pending`. A refresh calls
 * it again right before the build runs, so that `covers()` and the tool identities are current.
 */
async function prepareComputed(
  database: Database,
  github: GitHub,
  engine: ComputedEngine | null,
  target: ImagesTarget,
  before: ImageInventoryState,
  artifact: ArtifactOutcome,
  selected?: BuildTarget[],
): Promise<PreparedComputed> {
  const { repository, commit } = target
  const stored = before.inventory
  const dockerfiles = selected ?? (await enabledDockerfiles(database, repository, engine))
  const fromSource =
    github.anonymous || (engine?.browserGuest !== undefined && dockerfiles.length > 0)
  if (!fromSource && stored !== null && stored.contract !== COMPUTED) {
    return { computed: { problem: null, status: 'ci' }, pending: null }
  }
  if (dockerfiles.length === 0) {
    if (stored !== null) {
      await removeInventory(database, repository)
    }
    // Public lockfile-only scans have no artifact request to clear a previous image read error.
    if (github.anonymous && before.error !== null) {
      await saveImageRead(database, repository, null)
    }
    return {
      computed: { problem: null, status: stored === null ? 'off' : 'removed' },
      pending: null,
    }
  }
  if (artifact === 'failed') {
    return { computed: { problem: null, status: 'ci' }, pending: null }
  }
  if (engine === null) {
    return {
      computed: await failed(database, repository, 'this server runs without the inventory engine'),
      pending: null,
    }
  }
  const missing = await missingPrerequisites(engine)
  if (missing.length > 0) {
    return {
      computed: await failed(database, repository, `computed SBOMs need ${missing.join('; ')}`),
      pending: null,
    }
  }
  try {
    const tools = await toolIdentities(engine)
    const depCache = effectiveGoProxyDepCache(engine.depCache, repository)
    if (covers(before, commit, dockerfiles, tools, depCache)) {
      await saveImageRead(database, repository, null)
      return { computed: { problem: null, status: 'unchanged' }, pending: null }
    }
    return { computed: null, pending: { dockerfiles, target, tools } }
  } catch (error) {
    return {
      computed: await failed(
        database,
        repository,
        `computing its image SBOMs failed: ${message(error)}`,
      ),
      pending: null,
    }
  }
}

/**
 * Checks a repository's CI image artifact and determines whether a slow computed build is needed.
 * Fast outcomes (`ci`, `off`, `removed`, `unchanged`, or missing prerequisites) settle immediately
 * without running a build; only an actual build returns `pending`.
 */
async function prepareImages(
  database: Database,
  github: GitHub,
  engine: ComputedEngine | null,
  target: ImagesTarget,
  discoveryProblem: string | null = null,
  step?: (description: string) => void,
): Promise<PreparedImages> {
  // A partial or failed tree read leaves a mix of old and new Dockerfile paths in storage.
  if (
    discoveryProblem !== null &&
    (github.anonymous ||
      (engine?.browserGuest !== undefined &&
        (await computedChoice(database, target.repository, engine)).enabled))
  ) {
    return {
      artifact: 'none',
      computed: await failed(
        database,
        target.repository,
        `could not verify the full Dockerfile list. ${discoveryProblem}`,
      ),
      pending: null,
    }
  }
  const before = await imageInventory(database, target.repository)
  const selected =
    engine?.browserGuest === undefined
      ? undefined
      : await enabledDockerfiles(database, target.repository, engine)
  const artifact =
    github.anonymous || (selected?.length ?? 0) > 0
      ? 'none'
      : await refreshImageInventory(database, github, target, step)
  if (artifact === 'read') {
    return { artifact, computed: { problem: null, status: 'ci' }, pending: null }
  }
  step?.('Checking Dockerfiles and stored image SBOMs')
  return {
    artifact,
    ...(await prepareComputed(database, github, engine, target, before, artifact, selected)),
  }
}

/** Executes a prepared computed build and persists its result; `signal` stops the build. */
async function executePendingComputed(
  database: Database,
  github: GitHub,
  engine: ComputedEngine,
  pending: PendingComputedBuild,
  signal?: AbortSignal,
): Promise<ComputedReport> {
  const { dockerfiles, target, tools } = pending
  const { repository, commit } = target
  try {
    const token = await github.contentsToken(repository)
    const inventory = await computeImages(
      signal === undefined ? engine : { ...engine, signal },
      { commit, dockerfiles, repository, token },
      tools,
    )
    await saveInventory(database, target, inventory)
    await saveImageRead(database, repository, null)
    return { problem: null, status: 'computed' }
  } catch (error) {
    return await failed(database, repository, `computing its image SBOMs failed: ${message(error)}`)
  }
}

/**
 * Reads the published SBOM or runs the selected Dockerfiles according to the repository setting.
 */
async function refreshImages(
  database: Database,
  github: GitHub,
  engine: ComputedEngine | null,
  target: ImagesTarget,
): Promise<{ readonly artifact: ArtifactOutcome; readonly computed: ComputedReport }> {
  const prepared = await prepareImages(database, github, engine, target)
  if (prepared.pending === null || engine === null) {
    return {
      artifact: prepared.artifact,
      computed: prepared.computed ?? { problem: null, status: 'off' },
    }
  }
  return {
    artifact: prepared.artifact,
    computed: await executePendingComputed(database, github, engine, prepared.pending),
  }
}

export {
  computedChoice,
  computedImage,
  computeImages,
  covers,
  enabledDockerfiles,
  executePendingComputed,
  prepareComputed,
  prepareImages,
  refreshImages,
  saveComputedChoice,
}
export type {
  BuildTarget,
  ComputedChoice,
  ComputedReport,
  ComputeRequest,
  ImagesTarget,
  PendingComputedBuild,
  PreparedComputed,
  PreparedImages,
}
