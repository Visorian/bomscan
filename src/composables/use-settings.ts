import { computed, inject, reactive, ref, shallowRef } from 'vue'
import type { ComputedRef, InjectionKey, Ref, ShallowRef } from 'vue'

import { parseSettings } from '../../shared/settings-model.ts'
import type { GitHubAuth, Settings } from '../../shared/settings-model.ts'
import { apiRequest } from './api-request.ts'
import { pages } from './engine.ts'
import type { ImportsState } from './use-imports.ts'

/** The connection form. Secret fields stay empty unless a new value is entered. */
interface GitHubDraft {
  auth: GitHubAuth
  appId: string
  clientId: string
  callbackUrl: string
  privateKey: string
  clientSecret: string
  personalAccessToken: string
  removePrivateKey: boolean
  removeClientSecret: boolean
  removePersonalAccessToken: boolean
}

type Part = 'github' | 'selection' | 'public' | 'remove'

interface SettingsSession {
  readonly imports: ImportsState
  readonly settings: ShallowRef<Settings | null>
  readonly github: GitHubDraft
  readonly owners: Ref<string[]>
  readonly repositories: Ref<string[]>
  readonly savePublic: (names: readonly string[]) => Promise<void>
  /** Deselects one repository at once, leaving other unsaved picks in draft. */
  readonly removeRepository: (name: string) => Promise<void>
  readonly githubDirty: ComputedRef<boolean>
  readonly selectionDirty: ComputedRef<boolean>
  /** The part being saved, or `load` while reading the settings. */
  readonly busy: Ref<Part | 'load' | null>
  readonly errors: Record<Part | 'load', string>
  readonly feedback: Record<Part, string>
  readonly load: () => Promise<void>
  readonly saveGithub: () => Promise<void>
  readonly saveSelection: () => Promise<void>
}

function draftOf(settings: Settings | null): GitHubDraft {
  const github = settings?.github
  return {
    appId: github?.appId ?? '',
    auth: github?.auth ?? 'app',
    callbackUrl: github?.callbackUrl ?? '',
    clientId: github?.clientId ?? '',
    clientSecret: '',
    personalAccessToken: '',
    privateKey: '',
    removeClientSecret: false,
    removePersonalAccessToken: false,
    removePrivateKey: false,
  }
}

/** A secret to send: null removes it, undefined keeps it, text replaces it. */
function secret(value: string, remove: boolean): string | null | undefined {
  if (remove) {
    return null
  }
  return value.trim() === '' ? undefined : value
}

/**
 * The saved settings and the unsaved drafts of Settings and the repository dialog. Each part saves on its own, and
 * a save or reload leaves the other part's unsaved draft alone.
 */
export function useSettings(onSaved: (part: Part) => void, imports: ImportsState): SettingsSession {
  const settings = shallowRef<Settings | null>(null)
  const github = reactive<GitHubDraft>(draftOf(null))
  const owners = ref<string[]>([])
  const repositories = ref<string[]>([])
  const baseline = { github: JSON.stringify(github), selection: '[[],[]]' }
  const savedGithub = ref(baseline.github)
  const savedSelection = ref(baseline.selection)
  const selectionDraft = computed(() =>
    JSON.stringify([owners.value.toSorted(), repositories.value.toSorted()]),
  )
  const githubDirty = computed(() => JSON.stringify(github) !== savedGithub.value)
  const selectionDirty = computed(() => selectionDraft.value !== savedSelection.value)
  const busy = ref<Part | 'load' | null>(null)
  const errors = reactive({ github: '', load: '', selection: '', public: '', remove: '' })
  const feedback = reactive({ github: '', selection: '', public: '', remove: '' })

  /** Takes saved settings, replacing the drafts of `parts` and of parts without edits. */
  function apply(next: Settings, parts: readonly Part[]): void {
    settings.value = next
    if (parts.includes('github') || !githubDirty.value) {
      Object.assign(github, draftOf(next))
      savedGithub.value = JSON.stringify(github)
    }
    if (parts.includes('selection') || !selectionDirty.value) {
      owners.value = [...next.selection.owners]
      repositories.value = [...next.selection.repositories]
      savedSelection.value = selectionDraft.value
    }
  }

  async function load(): Promise<void> {
    busy.value = 'load'
    errors.load = ''
    try {
      apply(parseSettings(await apiRequest('/api/settings')), ['github', 'selection'])
      Object.assign(errors, { github: '', selection: '', public: '', remove: '' })
      Object.assign(feedback, { github: '', selection: '', public: '', remove: '' })
    } catch (error) {
      errors.load = error instanceof Error ? error.message : 'The settings could not be loaded.'
    } finally {
      busy.value = null
    }
  }

  async function save(part: Part, body: unknown, done: string): Promise<void> {
    if (busy.value !== null || settings.value === null) {
      return
    }
    busy.value = part
    errors[part] = ''
    feedback[part] = ''
    try {
      apply(parseSettings(await apiRequest('/api/settings', { body, method: 'PUT' })), [part])
      feedback[part] = done
      onSaved(part)
    } catch (error) {
      errors[part] = error instanceof Error ? error.message : 'The settings could not be saved.'
    } finally {
      busy.value = null
    }
  }

  return {
    busy,
    errors,
    feedback,
    github,
    githubDirty,
    imports,
    load,
    owners,
    // Public picks save immediately. Leave the connected repository checkboxes in draft.
    savePublic: async (names) => {
      await save(
        'public',
        {
          revision: settings.value?.revision,
          section: 'selection',
          selection: { ...settings.value?.selection, publicRepositories: names },
        },
        '',
      )
    },
    removeRepository: async (name) => {
      const selection = settings.value?.selection
      if (busy.value !== null || selection === undefined) {
        errors.remove = errors.load || 'Settings are still loading or saving. Try again.'
        return
      }
      const others = (names: readonly string[]) => names.filter((entry) => entry !== name)
      await save(
        'remove',
        {
          revision: settings.value?.revision,
          section: 'selection',
          selection: {
            owners: selection.owners,
            publicRepositories: others(selection.publicRepositories ?? []),
            repositories: others(selection.repositories),
          },
        },
        '',
      )
      if (!errors.remove) {
        repositories.value = others(repositories.value)
      }
    },
    repositories,
    saveGithub: async () => {
      await save(
        'github',
        {
          appId: github.appId,
          auth: github.auth,
          callbackUrl: github.callbackUrl,
          clientId: github.clientId,
          clientSecret: secret(github.clientSecret, github.removeClientSecret),
          personalAccessToken: secret(github.personalAccessToken, github.removePersonalAccessToken),
          privateKey: secret(github.privateKey, github.removePrivateKey),
          revision: settings.value?.revision,
          section: 'github',
        },
        pages ? 'GitHub access updated for this tab.' : 'GitHub connection saved.',
      )
    },
    saveSelection: async () => {
      await save(
        'selection',
        {
          revision: settings.value?.revision,
          section: 'selection',
          selection: {
            owners: owners.value,
            publicRepositories: settings.value?.selection.publicRepositories,
            repositories: repositories.value,
          },
        },
        'Selection saved. You can scan individual repositories in Findings.',
      )
    },
    selectionDirty,
    settings,
  }
}

/** The app provides its session to Findings and Settings under this key. */
const settingsSession: InjectionKey<SettingsSession> = Symbol('settings session')

/** The session the app provides. */
export function useSettingsSession(): SettingsSession {
  const session = inject(settingsSession)
  if (session === undefined) {
    throw new Error('The settings session is used outside the app.')
  }
  return session
}

export { settingsSession }
export type { SettingsSession }
