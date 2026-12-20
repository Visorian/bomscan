import type { GuestProgress, GuestSession } from '../../shared/browser-engine.ts'
import { parseSettings } from '../../shared/settings-model.ts'
import { serverRequest } from './api-request.ts'
import { guest, tailnet } from './engine.ts'

interface Loader {
  startGuest: (progress: GuestProgress, resume: boolean) => Promise<GuestSession>
}

function isLoader(value: unknown): value is Loader {
  return (
    typeof value === 'object' &&
    value !== null &&
    'startGuest' in value &&
    typeof value.startGuest === 'function'
  )
}

/** Merge only public names. Existing Linux credentials, imports and build trust stay in its disk. */
async function shareSelection(session: GuestSession): Promise<void> {
  const { selection } = await import('../../browser/loader/direct-store.ts')
  const { names } = await selection()
  const path = '/api/settings'
  const settings = parseSettings(await serverRequest(path, {}, session))
  const previous = settings.selection.publicRepositories ?? []
  const merged = [...new Set([...previous, ...names])]
  if (merged.length !== previous.length) {
    await serverRequest(
      path,
      {
        method: 'PUT',
        body: {
          section: 'selection',
          revision: settings.revision,
          selection: { ...settings.selection, publicRepositories: merged },
        },
      },
      session,
    )
  }
}

export async function activate(progress: GuestProgress, resume: boolean): Promise<void> {
  const url = new URL('loader.js', location.href)
  const loader: unknown = await import(url.href)
  if (!isLoader(loader)) {
    throw new Error('Could not load the Linux engine. Reload the page and try again.')
  }
  const active = await loader.startGuest(
    {
      ...progress,
      fail: (message) => {
        guest.value = undefined
        tailnet.value = undefined
        progress.fail(message)
      },
    },
    resume,
  )
  try {
    progress.step('Opening your repositories')
    await shareSelection(active)
    guest.value = active
  } catch (error) {
    await active.stop()
    throw error
  }
}

export async function disconnect(): Promise<void> {
  try {
    await guest.value?.stop()
  } finally {
    guest.value = undefined
    tailnet.value = undefined
  }
}
