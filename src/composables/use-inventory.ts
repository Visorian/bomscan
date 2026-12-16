import { onScopeDispose, ref, shallowRef } from 'vue'
import type { Ref, ShallowRef } from 'vue'

import type { RepositoryMappings } from '../../server/inventory-mapping.ts'
import type { SearchResult } from '../../server/inventory-search.ts'
import type { RepositoryInventory } from '../../server/inventory.ts'
import { array, fields } from '../../shared/json.ts'
import { apiRequest } from './api-request.ts'

function message(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback
}

/** Whether a value is an object whose named fields are a string and arrays, as the API answers. */
function shaped(value: unknown, text: string, lists: readonly string[]): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false
  }
  const data = fields(value)
  return typeof data.get(text) === 'string' && lists.every((name) => Array.isArray(data.get(name)))
}

function isInventoryList(value: unknown): value is RepositoryInventory[] {
  return (
    Array.isArray(value) &&
    value.every((entry) => shaped(entry, 'repository', ['services', 'candidates']))
  )
}

function isMappingList(value: unknown): value is RepositoryMappings[] {
  return (
    Array.isArray(value) &&
    value.every((entry) => shaped(entry, 'repository', ['services', 'candidates']))
  )
}

function isSearchResult(value: unknown): value is SearchResult {
  return (
    typeof value === 'object' &&
    value !== null &&
    'hits' in value &&
    Array.isArray(value.hits) &&
    'skipped' in value &&
    Array.isArray(value.skipped) &&
    value.hits.every((hit) => shaped(hit, 'repository', ['versions']))
  )
}

/** The `repositories` list of an Inventory API answer. */
function repositoriesOf(value: unknown): unknown[] {
  return array(fields(value).get('repositories'))
}

const invalid = 'The server returned an invalid inventory response.'

interface InventoryState {
  readonly repositories: ShallowRef<readonly RepositoryInventory[] | null>
  readonly loading: Ref<boolean>
  readonly error: Ref<string>
  readonly load: () => Promise<void>
}

/** Each selected repository's images next to its lockfiles, from the Inventory API. */
export function useInventory(): InventoryState {
  const repositories = shallowRef<readonly RepositoryInventory[] | null>(null)
  const loading = ref(false)
  const error = ref('')

  async function load(): Promise<void> {
    loading.value = true
    error.value = ''
    try {
      const list = repositoriesOf(await apiRequest('/api/inventory'))
      if (!isInventoryList(list)) {
        throw new TypeError(invalid)
      }
      repositories.value = list
    } catch (error_) {
      error.value = message(error_, 'The inventory could not be loaded.')
    } finally {
      loading.value = false
    }
  }

  return { error, load, loading, repositories }
}

interface SearchState {
  readonly result: ShallowRef<SearchResult | null>
  readonly searching: Ref<boolean>
  readonly error: Ref<string>
  readonly search: (query: string) => Promise<void>
}

/** The package search across every selected repository. */
export function useInventorySearch(): SearchState {
  const result = shallowRef<SearchResult | null>(null)
  const searching = ref(false)
  const error = ref('')
  let controller: AbortController | null = null

  async function search(query: string): Promise<void> {
    controller?.abort()
    const current = new AbortController()
    controller = current
    searching.value = true
    error.value = ''
    try {
      const answer = await apiRequest(`/api/inventory/search?q=${encodeURIComponent(query)}`, {
        signal: current.signal,
      })
      if (!isSearchResult(answer)) {
        throw new TypeError(invalid)
      }
      if (!current.signal.aborted) {
        result.value = answer
      }
    } catch (error_) {
      if (!current.signal.aborted) {
        result.value = null
        error.value = message(error_, 'The search failed.')
      }
    } finally {
      if (controller === current) {
        searching.value = false
      }
    }
  }

  onScopeDispose(() => {
    controller?.abort()
  })
  return { error, result, search, searching }
}

interface MappingState {
  readonly repositories: ShallowRef<readonly RepositoryMappings[] | null>
  readonly busy: Ref<boolean>
  readonly error: Ref<string>
  readonly feedback: Ref<string>
  readonly load: () => Promise<void>
  readonly save: (changes: readonly unknown[]) => Promise<void>
}

/** The workspace each image service is compared with, as Settings shows and changes it. */
export function useServiceMappings(): MappingState {
  const repositories = shallowRef<readonly RepositoryMappings[] | null>(null)
  const busy = ref(false)
  const error = ref('')
  const feedback = ref('')

  function apply(answer: unknown): void {
    const list = repositoriesOf(answer)
    if (!isMappingList(list)) {
      throw new TypeError(invalid)
    }
    repositories.value = list
  }

  async function load(): Promise<void> {
    error.value = ''
    try {
      apply(await apiRequest('/api/inventory/mappings'))
    } catch (error_) {
      error.value = message(error_, 'The service mappings could not be loaded.')
    }
  }

  async function save(changes: readonly unknown[]): Promise<void> {
    busy.value = true
    error.value = ''
    feedback.value = ''
    try {
      apply(await apiRequest('/api/inventory/mappings', { body: { changes }, method: 'PUT' }))
      feedback.value = 'Saved. The Inventory compares each service with its new workspace.'
    } catch (error_) {
      error.value = message(error_, 'The service mappings could not be saved.')
    } finally {
      busy.value = false
    }
  }

  return { busy, error, feedback, load, repositories, save }
}
