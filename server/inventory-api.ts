/*
 * The Inventory API: each selected repository's comparison, the package search and the service
 * mappings Settings shows and changes. Only stored repositories that the saved selection still
 * names are answered; an owner selected as a whole names all of its repositories.
 */
import type { Database } from '@tursodatabase/database'

import { isImportStorageKey } from '../shared/import-keys.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import { imageInventory } from './image-inventory.ts'
import { repositoryMappings, saveMappings } from './inventory-mapping.ts'
import type { RepositoryMappings } from './inventory-mapping.ts'
import { searchInventories } from './inventory-search.ts'
import type { SearchResult } from './inventory-search.ts'
import { inventories } from './inventory.ts'
import type { RepositoryInventory } from './inventory.ts'
import { selects } from './repository-selection.ts'
import { reportedRepositories } from './repository-store.ts'

interface InventorySources {
  readonly database: Database
  readonly settings: { readonly selection: () => RepositorySelection }
}

/** Repositories the selection names (and all imported targets) with something stored or a failed read. */
async function selectedStored(sources: InventorySources): Promise<string[]> {
  const selection = sources.settings.selection()
  return (await reportedRepositories(sources.database)).filter(
    (repository) => isImportStorageKey(repository) || selects(selection, repository),
  )
}

async function inventoryOverview(
  sources: InventorySources,
): Promise<{ readonly repositories: RepositoryInventory[] }> {
  return { repositories: await inventories(sources.database, await selectedStored(sources)) }
}

async function inventorySearch(sources: InventorySources, url: string): Promise<SearchResult> {
  const query = new URL(url, 'http://localhost').searchParams.get('q') ?? ''
  return await searchInventories(sources.database, await selectedStored(sources), query)
}

async function inventoryMappings(
  sources: InventorySources,
): Promise<{ readonly repositories: RepositoryMappings[] }> {
  const repositories = (await selectedStored(sources)).filter(
    (repository) => !isImportStorageKey(repository),
  )
  const mappings = await repositories.reduce<Promise<RepositoryMappings[]>>(
    async (done, repository) => {
      const { inventory } = await imageInventory(sources.database, repository)
      const services = (inventory?.images ?? []).map((image) => image.service)
      return [...(await done), await repositoryMappings(sources.database, repository, services)]
    },
    Promise.resolve([]),
  )
  return { repositories: mappings.filter((entry) => entry.services.length > 0) }
}

async function updateInventoryMappings(
  sources: InventorySources,
  body: unknown,
): Promise<{ readonly repositories: RepositoryMappings[] }> {
  await saveMappings(sources.database, body)
  return await inventoryMappings(sources)
}

export {
  inventoryMappings,
  inventoryOverview,
  inventorySearch,
  selectedStored,
  updateInventoryMappings,
}
