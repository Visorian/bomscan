/** The Pages implementation of the same operations the Vue dashboard uses on the server. */
import type { BuildRequest, FeedRepository, RepositoryBuild } from '../../shared/findings-model.ts'
import {
  buildStorageKey,
  importStorageKey,
  importTargetName,
  isBuildStorageKey,
  isImportStorageKey,
} from '../../shared/import-keys.ts'
import { fields, string } from '../../shared/json.ts'
import { RepositoryProblem } from '../../shared/repository-problem.ts'
import { publicRepositoryNames } from '../../shared/settings-model.ts'
import type { Settings } from '../../shared/settings-model.ts'
import { sha256 } from '../pilot/inputs.ts'
import type { BuildLog, BuildResult } from '../pilot/messages.ts'
import { directFindings, UNAVAILABLE } from './advisories.ts'
import { directInventory, directSearch } from './direct-inventory.ts'
import { remove, save, select, selection, snapshot, snapshots } from './direct-store.ts'
import type { Snapshot } from './direct-store.ts'
import { blank, buildTarget, localTarget } from './direct-target.ts'
import type { ScanInput } from './direct-target.ts'
import { checkRepository, githubSbom } from './repository.ts'
import { inventory, matchPackages } from './scan.ts'
import type { LocatedPackage, ScanRequest } from './scan.ts'

interface Options {
  readonly method?: string
  readonly body?: unknown
  readonly signal?: AbortSignal
}

let githubToken = ''

async function settings(): Promise<Settings> {
  const { revision, names } = await selection()
  return {
    revision,
    selection: { owners: [], repositories: [], publicRepositories: names },
    github: {
      auth: 'token',
      appId: '',
      clientId: '',
      callbackUrl: '',
      hasClientSecret: false,
      hasPrivateKey: false,
      hasPersonalAccessToken: githubToken !== '',
    },
  }
}

const requestGitHub: ScanRequest = async (url, init) => {
  const headers = new Headers(init.headers)
  if (githubToken !== '' && new URL(url).origin === 'https://api.github.com') {
    headers.set('Authorization', `Bearer ${githubToken}`)
  }
  return await fetch(url, { ...init, headers })
}

async function changeSettings(body: unknown, signal: AbortSignal): Promise<Settings> {
  const data = fields(body)
  const before = await selection()
  if (data.get('revision') !== before.revision) {
    throw new Error('Your selection changed in another tab. Reload and try again.')
  }
  if (data.get('section') === 'selection') {
    const names = publicRepositoryNames(
      fields(data.get('selection')).get('publicRepositories') ?? [],
    )
    const unavailable: Snapshot[] = []
    for (const name of names) {
      if (before.names.includes(name)) {
        continue
      }
      // oxlint-disable-next-line no-await-in-loop -- Stop checking a pasted list on the first invalid name or exhausted quota.
      const issue = await checkRepository(name, signal, requestGitHub)
      if (issue) {
        unavailable.push(failedRead(blank(name), undefined, issue))
      }
    }
    await select(before, names, unavailable)
  } else if (data.get('section') === 'github') {
    const token = string(data.get('personalAccessToken') ?? '').trim()
    if (token) {
      const result = await fetch('https://api.github.com/user', {
        credentials: 'omit',
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!result.ok) {
        throw new Error(`GitHub could not verify this token (HTTP ${result.status}).`)
      }
    }
    // Never persist the token in the scan database.
    githubToken = token
  }
  return await settings()
}

async function match(
  repository: FeedRepository,
  document: unknown,
  packages: readonly LocatedPackage[],
  signal: AbortSignal,
  progress: BuildLog,
): Promise<Snapshot> {
  if (packages.length === 0) {
    throw new Error('No supported package versions found.')
  }
  const update = (checked: number): void => {
    progress(
      `Checking ${checked} of ${packages.length} package versions with OSV`,
      86 + (8 * checked) / packages.length,
    )
  }
  update(0)
  const matches = await matchPackages(packages, signal, update)
  const findings = await directFindings(repository.repository, matches, signal, progress)
  signal.throwIfAborted()
  const matchError = findings.some((entry) => entry.summary === UNAVAILABLE)
    ? 'Some advisory details were unavailable. Severity and fix information may be incomplete.'
    : null
  return {
    repository: { ...repository, matchedAt: Date.now(), matchError },
    matches,
    findings,
    document,
  }
}

function summary({ repository: entry, findings, matches }: Snapshot) {
  return {
    name: importTargetName(entry.repository),
    storageKey: entry.repository,
    kind: 'local',
    importedAt: entry.scannedAt,
    images: entry.images.map((image) => ({
      ...image,
      digest: null,
      packages: matches.filter(
        (pkg) => pkg.locations?.some((location) => location.path === image.service) === true,
      ).length,
    })),
    components:
      entry.images.length > 0
        ? entry.images.reduce((sum, item) => sum + item.components, 0)
        : matches.length,
    packages: matches.length,
    findings: findings.length,
    matchedAt: entry.matchedAt,
    matchError: entry.matchError,
    metadata: null,
  }
}

interface Activity {
  step: string
  repository: string
  at: number
}
interface Refresh {
  startedAt: number
  repository: string | null
  activity?: Activity
}
let running: Refresh | null = null
let last:
  | (Refresh & {
      finishedAt: number
      collected: { repository: string; images: null }[]
      unavailable: string[]
      problem: string | null
    })
  | null = null
let recent: Activity[] = []
let controller: AbortController | null = null

function problem(error: unknown): string {
  return error instanceof Error ? error.message : 'Could not complete the scan.'
}

function failedRead(
  previous: FeedRepository,
  saved: Snapshot | undefined,
  error: unknown,
): Snapshot {
  return {
    document: saved?.document,
    matches: saved?.matches ?? [],
    findings: saved?.findings ?? [],
    repository: {
      ...previous,
      lockfiles: {
        ...previous.lockfiles,
        checkedAt: Date.now(),
        complete: false,
        failure: error instanceof RepositoryProblem ? error.reason : null,
        problem: problem(error),
      },
    },
  }
}

function failedMatch(input: ScanInput, error: unknown, saved?: Snapshot): Snapshot {
  const message = problem(error)
  // Keep the last complete report on failed refreshes. On a first scan the
  // inventory and download are still useful even when OSV is unavailable.
  const retained =
    saved && saved.repository.matchedAt !== null
      ? saved
      : {
          repository: input.repository,
          document: input.document,
          matches: Array.from(input.packages, (pkg) => ({ ...pkg, advisories: [] })),
          findings: [],
        }
  return {
    ...retained,
    repository: {
      ...retained.repository,
      matchError:
        retained.repository.matchedAt === null
          ? `Vulnerability status unknown. ${message}`
          : `Showing the previous scan. ${message}`,
    },
  }
}

const defaults = { directory: '', entry: '', pythonVersion: '3.14', ref: '', scripts: 'auto' }

async function shortDigest(text: string): Promise<string> {
  return (await sha256(new TextEncoder().encode(text))).slice(0, 8)
}

/** Building with the same options replaces the last scan. Other options get their own entry. */
async function buildName(request: BuildRequest, workspace: string | undefined): Promise<string> {
  const [repo] = publicRepositoryNames([request.repository])
  if (repo === undefined) {
    throw new Error('Enter a public GitHub repository.')
  }
  let name = repo.replaceAll(/\.{2,}/gu, '-')
  if (workspace !== undefined && workspace !== '.') {
    const path = workspace.toLowerCase().replaceAll(/[^a-z0-9_/-]/gu, '-')
    const full = `${name}/${path}`
    // A digest keeps paths apart that the storage name cannot hold unchanged.
    name =
      path === workspace && full.length <= 180
        ? full
        : `${full.slice(0, 180)}-${await shortDigest(workspace)}`
  }
  const { directory, entry, pythonVersion, ref, scripts } = { ...defaults, ...request }
  const options = { directory, entry, pythonVersion, ref, scripts }
  return JSON.stringify(options) === JSON.stringify(defaults)
    ? name
    : `${name}-${await shortDigest(JSON.stringify(options))}`
}

/** Keep artifact downloads in the tab. Persist only the SBOMs, the options and the OSV snapshot. */
export async function saveBuild(
  source: BuildRequest | File,
  build: BuildResult,
  signal: AbortSignal,
  progress: BuildLog,
): Promise<string> {
  let target: string
  if (source instanceof File) {
    const name = source.name
      .toLowerCase()
      .replaceAll(/[^a-z0-9_-]+/gu, '-')
      .slice(0, 100)
    target = `rust-${name}-${build.sha.slice(0, 10)}`
  } else {
    target = await buildName(source, build.workspace)
  }
  const input = await buildTarget(target, build)
  if (!(source instanceof File)) {
    input.repository = {
      ...input.repository,
      repository: buildStorageKey(target),
      build: {
        request: source,
        sha: build.sha,
        ...(build.script === undefined ? {} : { script: build.script }),
        ...(build.workspace === undefined ? {} : { workspace: build.workspace }),
      },
    }
  }
  const saved = await snapshot(input.repository.repository)
  signal.throwIfAborted()
  let result: Snapshot
  try {
    result = await match(input.repository, input.document, input.packages, signal, progress)
  } catch (error) {
    signal.throwIfAborted()
    result = failedMatch(input, error, saved)
  }
  signal.throwIfAborted()
  progress('Saving the scan in this browser', 99)
  await save(result)
  return result.repository.repository
}

/** Whether the branch, tag or commit of a saved build now names another commit. */
export async function buildChanged(
  { request, sha }: RepositoryBuild,
  signal: AbortSignal,
): Promise<boolean> {
  const [repo] = publicRepositoryNames([request.repository])
  const ref = encodeURIComponent(request.ref || 'HEAD')
  const response = await requestGitHub(
    `https://api.github.com/repos/${repo ?? ''}/commits/${ref}`,
    { credentials: 'omit', headers: { Accept: 'application/vnd.github.sha' }, signal },
  )
  if (!response.ok) {
    const limited = response.status === 403 || response.status === 429
    throw new Error(
      `GitHub ${response.status} ${limited ? 'rate limit ' : ''}reading the latest commit.`,
    )
  }
  return (await response.text()).trim() !== sha
}

/** Imports and builds live only in this browser, outside the repository selection. */
function isStored(name: string): boolean {
  return isImportStorageKey(name) || isBuildStorageKey(name)
}

async function check(name: string, signal: AbortSignal, progress: BuildLog): Promise<void> {
  const saved = await snapshot(name)
  const previous = saved?.repository ?? blank(name)
  const imported = isStored(name)
  let input: ScanInput | undefined
  let result: Snapshot
  try {
    if (imported) {
      if (!saved) {
        return
      }
      input = { repository: saved.repository, document: saved.document, packages: saved.matches }
    } else {
      progress('Reading GitHub lockfiles')
      const { document, coverage, locations } = await githubSbom(
        name,
        signal,
        progress,
        requestGitHub,
      )
      const info = inventory(document, locations)
      input = {
        repository: { ...blank(name), lockfiles: coverage, unresolved: info.skipped },
        document,
        packages: info.packages,
      }
    }
    result = await match(input.repository, input.document, input.packages, signal, progress)
  } catch (error) {
    signal.throwIfAborted()
    if (input) {
      result = failedMatch(input, error, saved)
    } else {
      result = failedRead(previous, saved, error)
    }
  }
  signal.throwIfAborted()
  if (imported ? (await snapshot(name)) !== undefined : (await selection()).names.includes(name)) {
    await save(result)
  }
}

/** Drops the match, but keeps the packages for the next one. */
async function reset(name: string): Promise<void> {
  if (running !== null) {
    throw new Error('Wait for the running refresh to finish.')
  }
  const saved = await snapshot(name)
  if (saved) {
    await save({
      ...saved,
      repository: { ...saved.repository, matchedAt: null, matchError: null },
      matches: Array.from(saved.matches, (pkg) => ({ ...pkg, advisories: [] })),
      findings: [],
    })
  }
}

async function refresh(target: string | null, signal: AbortSignal): Promise<void> {
  const job: Refresh = { repository: target, startedAt: Date.now() }
  running = job
  recent = []
  const collected: { repository: string; images: null }[] = []
  const update = (name: string, step: string): void => {
    job.activity = { repository: name, step, at: Date.now() }
    recent = [job.activity, ...recent].slice(0, 12)
  }
  let errorMessage = null
  try {
    const names = [
      ...(await selection()).names,
      ...(await snapshots()).map((s) => s.repository.repository).filter((name) => isStored(name)),
    ]
    for (const name of names) {
      if (target !== null && name !== target) {
        continue
      }
      signal.throwIfAborted()
      // oxlint-disable-next-line no-await-in-loop -- Keep each repository's requests and progress together.
      await check(name, signal, (step) => {
        update(name, step)
      })
      collected.push({ repository: name, images: null })
    }
  } catch (error) {
    errorMessage = signal.aborted ? 'Scan cancelled.' : problem(error)
  } finally {
    last = { ...job, finishedAt: Date.now(), problem: errorMessage, collected, unavailable: [] }
    running = null
    controller = null
  }
}

async function directApi(path: string, options: Options = {}): Promise<unknown> {
  const url = new URL(path, location.origin)
  const { method, body } = options
  const signal = options.signal ?? new AbortController().signal
  signal.throwIfAborted()
  switch (url.pathname) {
    case '/api/status': {
      return {
        runtime: { name: 'Browser', version: '' },
        github: {
          connected: false,
          tokenConfigured: githubToken !== '' || undefined,
          publicRepositories: (await selection()).names.length > 0,
        },
      }
    }
    case '/api/settings': {
      return method === 'PUT' ? await changeSettings(body, signal) : await settings()
    }
    case '/api/findings': {
      if (method === 'DELETE') {
        await reset(string(fields(body).get('repository')))
        return {}
      }
      const scans = await snapshots()
      return {
        selection: (await settings()).selection,
        repositories: scans.map((s) => s.repository),
        findings: scans.flatMap((s) => s.findings),
      }
    }
    case '/api/refresh': {
      if (method === 'POST' && running === null) {
        const name = fields(body ?? {}).get('repository')
        controller = new AbortController()
        void refresh(typeof name === 'string' ? name : null, controller.signal)
      }
      return { running, last, recent, scanner: { version: 'OSV API' } }
    }
    case '/api/direct/cancel': {
      controller?.abort()
      return {}
    }
    case '/api/direct/download': {
      const record = await snapshot(url.searchParams.get('repository') ?? '')
      if (record?.document === undefined) {
        throw new Error('Scan this source first.')
      }
      return record.document
    }
    case '/api/inventory': {
      return { repositories: directInventory(await snapshots()) }
    }
    case '/api/inventory/search': {
      return directSearch(await snapshots(), url.searchParams.get('q') ?? '')
    }
    case '/api/imports': {
      if (method === 'DELETE') {
        const name = string(fields(body).get('name'))
        await remove(isBuildStorageKey(name) ? name : importStorageKey(name))
        return {}
      }
      if (method === 'POST') {
        const { repository, document, packages } = localTarget(body)
        const result = await match(repository, document, packages, signal, () => {
          /* The import form tracks the whole OSV step. */
        })
        signal.throwIfAborted()
        await save(result)
        return {}
      }
      return {
        targets: (await snapshots())
          .filter((s) => isImportStorageKey(s.repository.repository))
          .map((s) => summary(s)),
      }
    }
    default: {
      throw new Error('The hosted dashboard doesn’t support this. Run Bomscan locally instead.')
    }
  }
}

export { directApi }
