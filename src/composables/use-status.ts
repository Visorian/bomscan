import { shallowRef } from 'vue'
import type { ShallowRef } from 'vue'

import type { ApplicationStatus } from '../../server/status.ts'
import { apiRequest } from './api-request.ts'

interface StatusState {
  readonly status: ShallowRef<ApplicationStatus | null>
  readonly error: ShallowRef<string | null>
  readonly loading: ShallowRef<boolean>
  readonly refresh: () => Promise<void>
}

function isApplicationStatus(value: unknown): value is ApplicationStatus {
  if (
    typeof value !== 'object' ||
    value === null ||
    !('runtime' in value) ||
    !('github' in value)
  ) {
    return false
  }
  const { github, runtime } = value
  return (
    (!('browserBuild' in value) || value.browserBuild === true) &&
    typeof runtime === 'object' &&
    runtime !== null &&
    'name' in runtime &&
    (runtime.name === 'Bun' || runtime.name === 'Node.js' || runtime.name === 'Browser') &&
    'version' in runtime &&
    typeof runtime.version === 'string' &&
    (!('acrLoginServer' in runtime) || typeof runtime.acrLoginServer === 'string') &&
    typeof github === 'object' &&
    github !== null &&
    'connected' in github &&
    typeof github.connected === 'boolean'
  )
}

/** The server's status, loaded from its JSON API. */
export function useStatus(): StatusState {
  const status = shallowRef<ApplicationStatus | null>(null)
  const failure = shallowRef<string | null>(null)
  const loading = shallowRef(false)

  async function refresh(): Promise<void> {
    loading.value = true
    failure.value = null
    try {
      const data = await apiRequest('/api/status')
      if (!isApplicationStatus(data)) {
        throw new Error('The server returned an invalid status response.')
      }
      status.value = data
    } catch (error) {
      failure.value = error instanceof Error ? error.message : 'Could not load the server status.'
    } finally {
      loading.value = false
    }
  }

  return { error: failure, loading, refresh, status }
}
