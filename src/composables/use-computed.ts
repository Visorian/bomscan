import { ref, shallowRef } from 'vue'
import type { Ref, ShallowRef } from 'vue'

import { parseComputedSettings } from '../../shared/computed-model.ts'
import type { ComputedSettings } from '../../shared/computed-model.ts'
import { apiRequest } from './api-request.ts'

/** One repository's switch as Settings saves it. */
interface ComputedChange {
  readonly repository: string
  readonly enabled: boolean
  readonly excluded: readonly string[]
  /** Dockerfiles built with their own directory as the build context. */
  readonly directories: readonly string[]
}

interface ComputedState {
  readonly settings: ShallowRef<ComputedSettings | null>
  readonly busy: Ref<boolean>
  readonly error: Ref<string>
  readonly feedback: Ref<string>
  readonly load: () => Promise<void>
  readonly save: (changes: readonly ComputedChange[]) => Promise<void>
}

function message(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback
}

/** Each selected repository's computed-SBOM switch and Dockerfiles, and the host's prerequisites. */
export function useComputedSettings(): ComputedState {
  const settings = shallowRef<ComputedSettings | null>(null)
  const busy = ref(false)
  const error = ref('')
  const feedback = ref('')

  async function load(): Promise<void> {
    error.value = ''
    try {
      settings.value = parseComputedSettings(await apiRequest('/api/computed'))
    } catch (error_) {
      error.value = message(error_, 'The computed SBOM settings could not be loaded.')
    }
  }

  async function save(changes: readonly ComputedChange[]): Promise<void> {
    busy.value = true
    error.value = ''
    feedback.value = ''
    try {
      settings.value = parseComputedSettings(
        await apiRequest('/api/computed', { body: { changes }, method: 'PUT' }),
      )
      feedback.value = settings.value.browser
        ? 'Saved. Refresh to use the selected source.'
        : 'Saved. The next refresh computes or removes the images.'
    } catch (error_) {
      error.value = message(error_, 'The computed SBOM settings could not be saved.')
    } finally {
      busy.value = false
    }
  }

  return { busy, error, feedback, load, save, settings }
}

export type { ComputedChange }
