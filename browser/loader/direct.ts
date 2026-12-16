/** The Pages implementation of the same operations the Vue dashboard uses on the server. */
import type { FeedRepository, FeedImage } from '../../shared/findings-model.ts'
import { importStorageKey, importTargetName, isImportStorageKey } from '../../shared/import-keys.ts'
import { array, fields, string } from '../../shared/json.ts'
import { RepositoryProblem } from '../../shared/repository-problem.ts'
import { publicRepositoryNames } from '../../shared/settings-model.ts'
import type { Settings } from '../../shared/settings-model.ts'
import { directFindings, UNAVAILABLE } from './advisories.ts'
import { directInventory, directSearch } from './direct-inventory.ts'
import { remove, save, select, selection, snapshot, snapshots } from './direct-store.ts'
import type { Snapshot } from './direct-store.ts'
import { checkRepository, githubSbom } from './repository.ts'
import { inventory, matchPackages } from './scan.ts'
import type { LocatedPackage, ScanRequest } from './scan.ts'

interface Options {
  readonly method?: string
  readonly body?: unknown
  readonly signal?: AbortSignal
}

const TARGET = /^[a-z0-9][a-z0-9._/-]{0,199}$/u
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
    // Never persist the token in the scan database, or send it to the optional relay.
    githubToken = token
  }
  return await settings()
}

function blank(repository: string): FeedRepository {
  return {
    repository,
    artifactId: null,
    contract: null,
    ignores: [],
    imageError: null,
    imageState: 'none',
    images: [],
    importKind: null,
    lockfiles: {
      checkedAt: null,
      collected: false,
      complete: false,
      lockfiles: [],
      problem: null,
      treeProblem: null,
    },
    matchedAt: null,
    matchError: null,
    position: null,
    scannedAt: null,
    unresolved: 0,
  }
}

type Progress = (step: string) => void

async function match(
  repository: FeedRepository,
  document: unknown,
  packages: readonly LocatedPackage[],
  signal: AbortSignal,
  progress: Progress,
): Promise<Snapshot> {
  if (packages.length === 0) {
    throw new Error('No supported package versions found. Vulnerability status is unknown.')
  }
  const update = (checked: number): void => {
    progress(`Checking ${checked} of ${packages.length} package versions with OSV`)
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

function localTarget(body: unknown): {
  repository: FeedRepository
  document: unknown
  packages: LocatedPackage[]
} {
  const input = fields(body)
  const name = string(input.get('target')).trim()
  if (!TARGET.test(name) || name.includes('..') || name.includes('//') || name.endsWith('/')) {
    throw new Error(
      'Use a lowercase target name with letters, digits, dots, underscores, slashes or hyphens.',
    )
  }
  const items = array(input.get('items'))
  const images: FeedImage[] = []
  const packages = new Map<string, LocatedPackage>()
  const entries = items.flatMap((item) => {
    const data = fields(item)
    const document = data.get('document')
    const sbom = fields(document)
    if (sbom.get('schema') === 'bomscan.sboms/v1') {
      return array(sbom.get('images'))
    }
    const service = string(data.get('service') ?? name)
    return [
      {
        service,
        reference: service,
        source: data.get('source') === 'archive' ? 'bomscan Wasm' : 'file',
        sbom: document,
      },
    ]
  })
  for (const entry of entries) {
    const image = fields(entry)
    const service = string(image.get('service'))
    if (images.some((existing) => existing.service === service)) {
      throw new Error(`Duplicate service “${service}”. Choose unique filenames.`)
    }
    const info = inventory(image.get('sbom'), service)
    for (const pkg of info.packages) {
      const key = JSON.stringify([pkg.ecosystem, pkg.name, pkg.version])
      const previous = packages.get(key)
      packages.set(
        key,
        previous
          ? { ...pkg, locations: [...(previous.locations ?? []), ...(pkg.locations ?? [])] }
          : pkg,
      )
    }
    images.push({
      service,
      source: string(image.get('source') ?? 'file'),
      reference: string(image.get('reference') ?? service),
      components: info.components,
      unmatched: info.skipped,
      computed: false,
    })
  }
  const document =
    items.length === 1
      ? fields(items[0]).get('document')
      : { schema: 'bomscan.sboms/v1', images: entries }
  return {
    repository: {
      ...blank(importStorageKey(name)),
      contract: 'imported',
      imageState: 'read',
      images,
      importKind: 'local',
      scannedAt: Date.now(),
      unresolved: images.reduce((sum, image) => sum + image.unmatched, 0),
    },
    document,
    packages: [...packages.values()],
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
    components: entry.images.reduce((sum, item) => sum + item.components, 0),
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

async function check(name: string, signal: AbortSignal, progress: Progress): Promise<void> {
  const saved = await snapshot(name)
  const previous = saved?.repository ?? blank(name)
  const imported = isImportStorageKey(name)
  let input:
    | { repository: FeedRepository; document: unknown; packages: readonly LocatedPackage[] }
    | undefined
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
    const message = problem(error)
    if (input) {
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
      result = {
        ...retained,
        repository: {
          ...retained.repository,
          matchError:
            retained.repository.matchedAt === null
              ? `Vulnerability status unknown. ${message}`
              : `Showing the previous scan. ${message}`,
        },
      }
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
      throw new Error(
        'This operation requires the Linux engine. Choose Tailscale or Bomscan relay in Scan mode.',
      )
    }
  }
}

export { directApi }
