import type { RepositoryCatalog, RepositorySelection } from '../shared/settings-model.ts'
import { discoverRepositories } from './github-catalog.ts'
import type { GitHubConnection } from './github-connect-data.ts'

/** The repositories a selection reads now, and the selected names the connection can't read. */
interface ResolvedSelection {
  readonly repositories: readonly string[]
  /** Selected owners, by login, and repositories, as `owner/name`, that the catalog lacks. */
  readonly unavailable: readonly string[]
  /**
   * Owners, by lowercase login, whose repositories couldn't be listed, such as an installation
   * without access: what is stored of their selected repositories stays until they can be read.
   */
  readonly unread: readonly string[]
}

/**
 * Applies a selection to the current catalog. A whole owner takes every repository it has now, so
 * one it gained since joins and one it lost drops out; a single repository stays selected but is
 * reported while the connection can't read it.
 */
function resolveSelection(
  catalog: RepositoryCatalog,
  selection: RepositorySelection,
): ResolvedSelection {
  const readable = new Map(
    catalog.owners
      .filter((owner) => owner.problem === null)
      .map((owner) => [
        owner.login.toLowerCase(),
        owner.repositories.map((entry) => entry.fullName),
      ]),
  )
  const available = new Set([...readable.values()].flat())
  const fromOwners = selection.owners.flatMap((owner) => readable.get(owner) ?? [])
  const single = selection.repositories.filter((name) => available.has(name))
  return {
    repositories: [...new Set([...fromOwners, ...single])].toSorted(),
    unavailable: [
      ...selection.owners.filter((owner) => !readable.has(owner)),
      ...selection.repositories.filter((name) => !available.has(name)),
    ],
    unread: catalog.owners
      .filter((owner) => owner.problem !== null)
      .map((owner) => owner.login.toLowerCase()),
  }
}

/** Whether a selection names a repository, by its name or its whole owner, in any case. */
function selects(selection: RepositorySelection, repository: string): boolean {
  const name = repository.toLowerCase()
  const owner = name.slice(0, name.indexOf('/'))
  return (
    selection.publicRepositories?.includes(name) === true ||
    selection.repositories.some((selected) => selected.toLowerCase() === name) ||
    selection.owners.some((selected) => selected.toLowerCase() === owner)
  )
}

/** The selected repositories as of now, read from GitHub with the saved connection. */
async function selectedRepositories(
  connection: GitHubConnection,
  selection: RepositorySelection,
  request: typeof fetch = fetch,
): Promise<ResolvedSelection> {
  return resolveSelection(await discoverRepositories(connection, request), selection)
}

export { resolveSelection, selectedRepositories, selects }
export type { ResolvedSelection }
