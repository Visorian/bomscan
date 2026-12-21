/** The Pages implementation of the same operations the Vue dashboard uses on the server. */
import type { FeedRepository } from '../../shared/findings-model.ts'
import { importStorageKey, importTargetName, isImportStorageKey } from '../../shared/import-keys.ts'
import { fields, string } from '../../shared/json.ts'
import { RepositoryProblem } from '../../shared/repository-problem.ts'
import { publicRepositoryNames } from '../../shared/settings-model.ts'
import type { Settings } from '../../shared/settings-model.ts'
import { sha256 } from '../pilot/inputs.ts'
import type { BuildLog, BuildResult } from '../pilot/messages.ts'
import { directFindings, UNAVAILABLE } from './advisories.ts'
import { directInventory, directSearch } from './direct-inventory.ts'
import {
  insertBuild,
  remove,
  save,
  select,
  selection,
  snapshot,
  snapshots,
} from './direct-store.ts'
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

/** Keep artifact downloads in the tab. Persist only the SBOMs and OSV snapshot. */
export async function saveBuild(
  repository: string | File,
  build: BuildResult,
  signal: AbortSignal,
  progress: BuildLog,
): Promise<string> {
  const [repo] =
    typeof repository === 'string'
      ? publicRepositoryNames([repository])
      : [
          `rust-${repository.name
            .toLowerCase()
            .replaceAll(/[^a-z0-9_-]+/gu, '-')
            .slice(0, 100)}`,
        ]
  if (repo === undefined) {
    throw new Error('Enter a public GitHub repository.')
  }
  let name = repo.replaceAll(/\.{2,}/gu, '-')
  if (build.workspace !== undefined) {
    // Different packages at the same commit must not replace each other.
    const path = build.workspace.toLowerCase().replaceAll(/[^a-z0-9_/-]/gu, '-')
    const digest = await sha256(new TextEncoder().encode(build.workspace))
    const prefix = `${name}/${path}`.slice(0, 180)
    name = `${prefix}-${digest.slice(0, 8)}`
  }
  const target = `${name}-${build.sha.slice(0, 10)}`
  const input = await buildTarget(target, build)
  signal.throwIfAborted()
  let result: Snapshot
  try {
    result = await match(input.repository, input.document, input.packages, signal, progress)
  } catch (error) {
    signal.throwIfAborted()
    result = failedMatch(input, error)
  }
  signal.throwIfAborted()
  progress('Saving the scan in this browser', 99)
  return await insertBuild(result)
}

async function check(name: string, signal: AbortSignal, progress: BuildLog): Promise<void> {
  const saved = await snapshot(name)
  const previous = saved?.repository ?? blank(name)
  const imported = isImportStorageKey(name)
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
      ...(await snapshots())
        .filter((s) => isImportStorageKey(s.repository.repository))
        .map((s) => s.repository.repository),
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
        runtime: { name: 'Browser', version: '', browser: true },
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
      return { running, last, recent, scanner: { browser: true, version: 'OSV API' } }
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
        await remove(importStorageKey(string(fields(body).get('name'))))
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
      throw new Error('This operation requires the Linux engine. Choose Tailscale in Scan mode.')
    }
  }
}

export { directApi }
