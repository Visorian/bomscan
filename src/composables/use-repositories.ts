import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue'
import type { ComputedRef, Ref, ShallowRef } from 'vue'

import { fields, string } from '../../shared/json.ts'
import { parseRepositoryCatalog } from '../../shared/settings-model.ts'
import type { OwnerOption, RepositoryCatalog } from '../../shared/settings-model.ts'
import { apiRequest } from './api-request.ts'

interface RepositoryController {
  readonly catalog: ShallowRef<RepositoryCatalog | null>
  readonly connecting: Ref<boolean>
  readonly error: ComputedRef<string>
  readonly loading: Ref<boolean>
  readonly query: Ref<string>
  /** The owners whose login or repositories match the search, with the matching repositories. */
  readonly owners: ComputedRef<readonly OwnerOption[]>
  readonly connect: () => Promise<void>
  readonly refresh: () => Promise<void>
}

function authorizationUrl(value: unknown): string {
  const url = new URL(string(fields(value).get('url')))
  if (url.origin !== 'https://github.com' || url.pathname !== '/login/oauth/authorize') {
    throw new TypeError('The server returned an invalid GitHub address.')
  }
  return url.href
}

function matching(owner: OwnerOption, query: string): OwnerOption | null {
  if (owner.login.toLowerCase().includes(query)) {
    return owner
  }
  const repositories = owner.repositories.filter((entry) => entry.fullName.includes(query))
  return repositories.length === 0 ? null : { ...owner, repositories }
}

/** The repositories the saved connection can read, loaded while `enabled` is true. */
export function useRepositories(enabled: () => boolean): RepositoryController {
  const catalog = shallowRef<RepositoryCatalog | null>(null)
  const failure = ref('')
  // Kept apart, so the list loading after GitHub's redirect doesn't clear it.
  const callbackFailure = ref('')
  const error = computed(() => failure.value || callbackFailure.value)
  const loading = ref(false)
  const connecting = ref(false)
  const query = ref('')
  const owners = computed(() => {
    const wanted = query.value.trim().toLowerCase()
    return (catalog.value?.owners ?? []).flatMap((owner) => matching(owner, wanted) ?? [])
  })
  let controller: AbortController | null = null

  // GitHub sends the browser back with this parameter when authorization failed.
  function readCallbackError(): void {
    const url = new URL(location.href)
    if (url.searchParams.has('github_error')) {
      callbackFailure.value = 'GitHub authorization could not be completed. Connect again.'
      url.searchParams.delete('github_error')
      history.replaceState(history.state, '', `${url.pathname}${url.search}${url.hash}`)
    }
  }

  async function refresh(): Promise<void> {
    controller?.abort()
    if (!enabled()) {
      loading.value = false
      return
    }
    const current = new AbortController()
    controller = current
    loading.value = true
    failure.value = ''
    try {
      const result = await apiRequest('/api/github/repositories', { signal: current.signal })
      if (!current.signal.aborted) {
        catalog.value = parseRepositoryCatalog(result)
      }
    } catch (error_) {
      if (!current.signal.aborted) {
        failure.value = error_ instanceof Error ? error_.message : 'GitHub could not be read.'
      }
    } finally {
      if (controller === current) {
        loading.value = false
      }
    }
  }

  async function connect(): Promise<void> {
    connecting.value = true
    failure.value = ''
    callbackFailure.value = ''
    try {
      location.assign(authorizationUrl(await apiRequest('/api/github/connect', { method: 'POST' })))
    } catch (error_) {
      failure.value = error_ instanceof Error ? error_.message : 'GitHub could not be opened.'
      connecting.value = false
    }
  }

  watch(enabled, () => {
    void refresh()
  })
  onMounted(() => {
    readCallbackError()
    void refresh()
  })
  onScopeDispose(() => {
    controller?.abort()
  })
  return { catalog, connect, connecting, error, loading, owners, query, refresh }
}
