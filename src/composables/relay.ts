import type { GuestNetwork, GuestProgress, GuestSession } from '../../shared/browser-engine.ts'
import { parseSettings } from '../../shared/settings-model.ts'
import { serverRequest } from './api-request.ts'
import { guest, tailnet } from './engine.ts'

const localHosts = new Set(['localhost', '127.0.0.1', '[::1]'])
const localRelay = 'ws://127.0.0.1:8791/'
const timeout = 8000

export function relayAddress(input: string): string {
  const url = URL.parse(input.trim())
  if (
    !url ||
    (url.protocol !== 'wss:' && !(url.protocol === 'ws:' && localHosts.has(url.hostname))) ||
    url.username ||
    url.password ||
    url.hash
  ) {
    throw new Error('Use wss:// for a trusted remote relay or ws:// on localhost.')
  }
  return url.href
}

/** No socket or guest code is needed to open the dashboard or inspect capabilities. */
export async function testRelay(input: string, signal: AbortSignal): Promise<string> {
  const endpoint = relayAddress(input)
  signal.throwIfAborted()
  const socket = new WebSocket(endpoint)
  try {
    await new Promise<void>((resolve, reject) => {
      function fail(): void {
        reject(
          new Error(
            'Could not connect. Check that the relay is running, the origin matches and local network access is allowed.',
          ),
        )
      }
      socket.addEventListener(
        'open',
        () => {
          resolve()
        },
        { once: true },
      )
      socket.addEventListener('error', fail, { once: true })
      socket.addEventListener('close', fail, { once: true })
      AbortSignal.any([signal, AbortSignal.timeout(timeout)]).addEventListener('abort', fail, {
        once: true,
      })
    })
  } finally {
    socket.close()
  }
  return endpoint
}

interface Loader {
  startGuest: (
    network: GuestNetwork,
    progress: GuestProgress,
    resume: boolean,
  ) => Promise<GuestSession>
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

export async function activate(
  network: GuestNetwork,
  progress: GuestProgress,
  resume: boolean,
): Promise<void> {
  const url = new URL('loader.js', location.href)
  const loader: unknown = await import(url.href)
  if (!isLoader(loader)) {
    throw new Error('Could not load the Linux engine. Reload the page and try again.')
  }
  const active = await loader.startGuest(
    network,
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

export { localRelay }
