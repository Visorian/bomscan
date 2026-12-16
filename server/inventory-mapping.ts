/*
 * Which lockfile workspace builds each image service. bomscan proposes one by name: a service
 * matches a workspace when its name equals the workspace directory's name or its package name, or a
 * lockfile when it equals the name of the lockfile's directory (the repository's name for the root),
 * ignoring case, a package scope and everything but letters and digits. A person can choose another
 * workspace, or none, in Settings. A service without a mapping is compared with every lockfile of
 * its repository.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { array, fields, string } from '../shared/json.ts'
import { workspaceNames } from './bun-lock.ts'
import { blobText, repositorySnapshots } from './lockfile-store.ts'
import { SettingsError } from './settings-error.ts'

/** A lockfile, or one workspace of a bun.lock when `workspace` names its path ('' is the root). */
interface WorkspaceRef {
  readonly lockfile: string
  readonly workspace: string | null
}

interface WorkspaceCandidate extends WorkspaceRef {
  readonly label: string
}

/** How a service's mapping came about. */
type MappingSource = 'proposed' | 'chosen' | 'none' | 'missing'

interface ServiceMapping {
  readonly service: string
  /** bomscan's proposal from the names, or null when no single workspace matches. */
  readonly proposed: WorkspaceRef | null
  /** What a person chose in Settings: a workspace, 'none' for every lockfile, or null to follow the proposal. */
  readonly chosen: WorkspaceRef | 'none' | null
  /** What the comparison uses; null compares every lockfile of the repository. */
  readonly effective: WorkspaceRef | null
  /** 'missing' when the chosen workspace is no longer on the branch. */
  readonly source: MappingSource
}

interface RepositoryMappings {
  readonly repository: string
  readonly candidates: readonly WorkspaceCandidate[]
  readonly services: readonly ServiceMapping[]
}

/** A candidate with the names a service can match it by. */
interface NamedCandidate {
  readonly ref: WorkspaceCandidate
  readonly names: readonly string[]
}

const SCOPE = /^@[^/]+\//u
const NOT_ALPHANUMERIC = /[^\da-z]/gu

function normalized(name: string): string {
  return name.toLowerCase().replace(SCOPE, '').replaceAll(NOT_ALPHANUMERIC, '')
}

function sameRef(left: WorkspaceRef, right: WorkspaceRef): boolean {
  return left.lockfile === right.lockfile && left.workspace === right.workspace
}

function refLabel(ref: WorkspaceRef): string {
  if (ref.workspace === null) {
    return ref.lockfile
  }
  return `${ref.lockfile} › ${ref.workspace === '' ? 'root workspace' : ref.workspace}`
}

/** The lockfiles and bun.lock workspaces of a repository's branch head, with the names each matches. */
async function candidatesOf(database: Database, repository: string): Promise<NamedCandidate[]> {
  const snapshots = [...(await repositorySnapshots(database, repository)).values()]
  const repositoryName = repository.split('/').at(-1) ?? repository
  const lists = await Promise.all(
    snapshots.map(async (snapshot) => {
      const directory = posix.dirname(snapshot.path)
      const whole: WorkspaceRef = { lockfile: snapshot.path, workspace: null }
      const own: NamedCandidate = {
        names: [directory === '.' ? repositoryName : posix.basename(directory)],
        ref: { label: refLabel(whole), lockfile: whole.lockfile, workspace: null },
      }
      const content =
        posix.basename(snapshot.path) === 'bun.lock' && snapshot.blobSha !== null
          ? await blobText(database, snapshot.blobSha)
          : null
      if (content === null) {
        return [own]
      }
      let workspaces: Map<string, string | null>
      try {
        workspaces = workspaceNames(content)
      } catch {
        return [own]
      }
      return [own].concat(
        [...workspaces].map(([path, name]) => {
          const ref: WorkspaceRef = { lockfile: snapshot.path, workspace: path }
          const names = path === '' ? [] : [posix.basename(path)]
          if (name !== null) {
            names.push(name)
          }
          return { names, ref: { label: refLabel(ref), lockfile: snapshot.path, workspace: path } }
        }),
      )
    }),
  )
  return lists.flat()
}

/** The single candidate whose names match the service, preferring a workspace over a whole lockfile. */
function propose(
  service: string,
  candidates: readonly { readonly ref: WorkspaceRef; readonly names: readonly string[] }[],
): WorkspaceRef | null {
  const wanted = normalized(service)
  const matches = candidates.filter((candidate) =>
    candidate.names.some((name) => normalized(name) === wanted),
  )
  const workspaces = matches.filter((candidate) => candidate.ref.workspace !== null)
  const preferred = workspaces.length > 0 ? workspaces : matches
  const [only] = preferred
  return preferred.length === 1 && only !== undefined
    ? { lockfile: only.ref.lockfile, workspace: only.ref.workspace }
    : null
}

async function storedChoices(
  database: Database,
  repository: string,
): Promise<Map<string, WorkspaceRef | 'none'>> {
  const rows: unknown = await database.all(
    'SELECT service, lockfile, workspace FROM service_workspaces WHERE repository = ?',
    repository,
  )
  return new Map(
    array(rows).map((value) => {
      const row = fields(value)
      const lockfile = row.get('lockfile') ?? null
      const workspace = row.get('workspace') ?? null
      return [
        string(row.get('service')),
        lockfile === null
          ? 'none'
          : {
              lockfile: string(lockfile),
              workspace: workspace === null ? null : string(workspace),
            },
      ]
    }),
  )
}

/** The mapping of each of a repository's image services, and the workspaces it could have. */
async function repositoryMappings(
  database: Database,
  repository: string,
  services: readonly string[],
): Promise<RepositoryMappings> {
  const candidates = await candidatesOf(database, repository)
  const choices = await storedChoices(database, repository)
  return {
    candidates: candidates.map((candidate) => candidate.ref),
    repository,
    services: services.map((service): ServiceMapping => {
      const proposed = propose(service, candidates)
      const chosen = choices.get(service) ?? null
      if (chosen === 'none') {
        return { chosen, effective: null, proposed, service, source: 'none' }
      }
      if (chosen !== null) {
        const present = candidates.some((candidate) => sameRef(candidate.ref, chosen))
        return present
          ? { chosen, effective: chosen, proposed, service, source: 'chosen' }
          : { chosen, effective: null, proposed, service, source: 'missing' }
      }
      return { chosen, effective: proposed, proposed, service, source: 'proposed' }
    }),
  }
}

/** One change from Settings: follow the proposal, compare every lockfile, or use a workspace. */
interface MappingChange {
  readonly repository: string
  readonly service: string
  readonly mapping: 'proposed' | 'none' | WorkspaceRef
}

function changeOf(value: unknown): MappingChange {
  let data: ReadonlyMap<string, unknown>
  try {
    data = fields(value)
  } catch {
    throw new SettingsError('Each mapping must be an object.')
  }
  const repository = data.get('repository')
  const service = data.get('service')
  const mapping = data.get('mapping')
  if (typeof repository !== 'string' || typeof service !== 'string') {
    throw new SettingsError('Each mapping names a repository and a service.')
  }
  if (mapping === 'proposed' || mapping === 'none') {
    return { mapping, repository, service }
  }
  const ref = typeof mapping === 'object' && mapping !== null ? fields(mapping) : null
  const lockfile = ref?.get('lockfile')
  const workspace = ref?.get('workspace') ?? null
  if (typeof lockfile !== 'string' || (workspace !== null && typeof workspace !== 'string')) {
    throw new SettingsError(
      `The mapping of ${repository} ${service} must be "proposed", "none" or a lockfile and workspace.`,
    )
  }
  return { mapping: { lockfile, workspace }, repository, service }
}

/** Saves mapping changes after checking each names a workspace its repository has. */
async function saveMappings(database: Database, body: unknown): Promise<void> {
  const list = fields(typeof body === 'object' && body !== null ? body : {}).get('changes')
  if (!Array.isArray(list)) {
    throw new SettingsError('Send the mapping changes as {"changes": [...]}.')
  }
  const changes = list.map((value) => changeOf(value))
  await Promise.all(
    changes.map(async (change) => {
      const { mapping } = change
      if (typeof mapping === 'string') {
        return
      }
      const candidates = await candidatesOf(database, change.repository)
      if (!candidates.some((candidate) => sameRef(candidate.ref, mapping))) {
        throw new SettingsError(
          `${change.repository} has no ${refLabel(mapping)} on its default branch.`,
        )
      }
    }),
  )
  await database.batch(
    changes.map((change) => {
      const { mapping, repository, service } = change
      if (mapping === 'proposed') {
        return {
          args: [repository, service],
          sql: 'DELETE FROM service_workspaces WHERE repository = ? AND service = ?',
        }
      }
      return {
        args:
          mapping === 'none'
            ? [repository, service, null, null]
            : [repository, service, mapping.lockfile, mapping.workspace],
        sql: 'INSERT OR REPLACE INTO service_workspaces VALUES (?, ?, ?, ?)',
      }
    }),
    'immediate',
  )
}

export { refLabel, repositoryMappings, saveMappings }
export type { MappingSource, RepositoryMappings, ServiceMapping, WorkspaceCandidate, WorkspaceRef }
