/*
 * The computed-SBOM settings Settings shows and changes: each selected repository's switch and
 * Dockerfiles, and where this host runs the engine's builds or what it lacks to run them.
 */
import type { Database } from '@tursodatabase/database'

import type { ComputedRepository, ComputedSettings } from '../shared/computed-model.ts'
import { isImportStorageKey } from '../shared/import-keys.ts'
import { fields } from '../shared/json.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import { runtimeChoice } from './computed-engine.ts'
import type { ComputedEngine } from './computed-engine.ts'
import { computedChoice, saveComputedChoice } from './computed-sboms.ts'
import { repositoryDockerfiles } from './dockerfiles.ts'
import { SBOMS } from './image-artifacts.ts'
import { storedArtifact } from './image-inventory.ts'
import { selectedStored } from './inventory-api.ts'
import { SettingsError } from './settings-error.ts'

interface ComputedSources {
  readonly database: Database
  readonly engine: ComputedEngine
  readonly settings: { readonly selection: () => RepositorySelection }
}

async function repositoryEntry(
  database: Database,
  repository: string,
  engine: ComputedEngine,
): Promise<ComputedRepository> {
  const choice = await computedChoice(database, repository, engine)
  const excluded = new Set(choice.excluded)
  const directories = new Set(choice.directories)
  const artifact = await storedArtifact(database, repository)
  return {
    authoritative: artifact?.contract === SBOMS ? SBOMS : null,
    dockerfiles: (await repositoryDockerfiles(database, repository)).map((dockerfile) => ({
      context: directories.has(dockerfile.path) ? ('directory' as const) : ('root' as const),
      enabled: !excluded.has(dockerfile.path),
      path: dockerfile.path,
      service: dockerfile.service,
    })),
    enabled: choice.enabled,
    repository,
  }
}

/** A public repository can opt into a browser build before its first tree read. */
function publicPicks(sources: ComputedSources): readonly string[] {
  return sources.engine.browserGuest === undefined
    ? []
    : (sources.settings.selection().publicRepositories ?? [])
}

async function computedSettings(sources: ComputedSources): Promise<ComputedSettings> {
  const stored = await selectedStored(sources)
  const pending = new Set(publicPicks(sources).filter((name) => !stored.includes(name)))
  const repositories = await [...stored, ...pending]
    .toSorted()
    .filter((repository) => !isImportStorageKey(repository))
    .reduce<Promise<ComputedRepository[]>>(
      async (done, repository) => [
        ...(await done),
        await repositoryEntry(sources.database, repository, sources.engine),
      ],
      Promise.resolve([]),
    )
  return {
    ...(sources.engine.browserGuest === undefined ? {} : { browser: true as const }),
    engine: await runtimeChoice(sources.engine),
    repositories: repositories.filter(
      (entry) => pending.has(entry.repository) || entry.enabled || entry.dockerfiles.length > 0,
    ),
  }
}

/** One change: a repository's switch, and the Dockerfiles it leaves out. */
interface ComputedChange {
  readonly repository: string
  readonly enabled: boolean
  readonly excluded: readonly string[]
  readonly directories: readonly string[]
}

function isPathList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((path) => typeof path === 'string')
}

function changeOf(value: unknown): ComputedChange {
  const data = typeof value === 'object' && value !== null ? fields(value) : null
  const repository = data?.get('repository')
  const enabled = data?.get('enabled')
  const excluded = data?.get('excluded')
  const directories = data?.get('directories')
  if (
    typeof repository !== 'string' ||
    typeof enabled !== 'boolean' ||
    !isPathList(excluded) ||
    !isPathList(directories)
  ) {
    throw new SettingsError(
      'Each change names a repository, whether it computes SBOMs, the Dockerfiles it leaves out and those built in their own directory.',
    )
  }
  return { directories, enabled, excluded, repository }
}

/** Saves switch changes for selected repositories, leaving out only Dockerfiles they have. */
async function updateComputedSettings(
  sources: ComputedSources,
  body: unknown,
): Promise<ComputedSettings> {
  const list = fields(typeof body === 'object' && body !== null ? body : {}).get('changes')
  if (!Array.isArray(list)) {
    throw new SettingsError('Send the changes as {"changes": [...]}.')
  }
  const changes = list.map((value) => changeOf(value))
  const selected = new Set([...(await selectedStored(sources)), ...publicPicks(sources)])
  await Promise.all(
    changes.map(async (change) => {
      if (!selected.has(change.repository)) {
        throw new SettingsError(`${change.repository} is not a selected repository bomscan read.`)
      }
      const paths = new Set(
        (await repositoryDockerfiles(sources.database, change.repository)).map(
          (dockerfile) => dockerfile.path,
        ),
      )
      const unknown = [...change.excluded, ...change.directories].find((path) => !paths.has(path))
      if (unknown !== undefined) {
        throw new SettingsError(`${change.repository} has no ${unknown} on its default branch.`)
      }
    }),
  )
  await changes.reduce<Promise<void>>(async (done, change) => {
    await done
    await saveComputedChoice(sources.database, change.repository, change, sources.engine)
  }, Promise.resolve())
  return await computedSettings(sources)
}

export { computedSettings, updateComputedSettings }
