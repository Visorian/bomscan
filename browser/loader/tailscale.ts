import type {
  NetSpec,
  TailscaleStatus,
  TailscaleExitNodeStatus,
  TailscaleClient,
} from 'unkernel/web'

import type { GuestNetwork, GuestProgress } from '../../shared/browser-engine.ts'

/** The browser SDK requires a backend. With an exit node it carries IPv4 and
 * DNS over the tunnel. No WebSocket destination is available as a fallback. */
export function networkSpec(network: GuestNetwork): NetSpec {
  return network.kind === 'relay'
    ? { kind: 'net', backend: { kind: 'wisp', servers: network.endpoint } }
    : {
        kind: 'net',
        backend: { kind: 'wisp', servers: [] },
        tailscale: {
          hostname: 'bomscan',
          ephemeral: true,
          acceptRoutes: false,
          guestAddress: false,
        },
      }
}

type Status = Pick<TailscaleStatus, 'state' | 'authURL' | 'exitNodes' | 'exitNode' | 'error'>
interface Client {
  readonly status: () => Status
  readonly on: (event: 'status', listener: (status: Status) => void) => () => void
  readonly setExitNode: TailscaleClient['setExitNode']
}

function label(peer: TailscaleExitNodeStatus): string {
  return peer.hostname || peer.name || peer.address
}

/** Don't install tools or start the dashboard server until the user's chosen
 * exit node is serving the guest. Keep reporting route changes after boot. */
export function connectTailnet(
  client: Client,
  ui: Pick<GuestProgress, 'tailnet' | 'signal'>,
): { ready: Promise<boolean>; dispose: () => void } {
  const ready = Promise.withResolvers<boolean>()
  let selected = ''
  let active = false
  function choose(address: string): void {
    const current = client.status()
    const node = current.exitNodes.find((peer) => peer.address === address && peer.online !== false)
    if (!node || !address || selected || current.state !== 'running' || ui.signal.aborted) {
      return
    }
    selected = address
    client.setExitNode(address)
    update(client.status())
  }
  function update(status: Status): void {
    if (selected) {
      const route = status.exitNode
      const connected =
        status.state === 'running' &&
        route?.usable === true &&
        route.peer?.address === selected &&
        route.selected === selected
      ui.tailnet({
        state: connected ? 'connected' : 'unavailable',
        node: route?.peer ? label(route.peer) : selected,
      })
      if (connected) {
        active = true
        ready.resolve(true)
      } else if (!active && route?.reason !== undefined) {
        ready.reject(new Error(`The selected exit node is unavailable (${route.reason}).`))
      }
      return
    }
    if (status.state === 'stopped' || status.state === 'logged-out') {
      ready.reject(new Error('Tailscale disconnected. Start a new session to retry.'))
      return
    }
    if (status.authURL !== undefined) {
      const url = URL.parse(status.authURL)
      if (url?.origin !== 'https://login.tailscale.com' || url.username || url.password) {
        ready.reject(new Error('The Tailscale sign-in address could not be verified.'))
        return
      }
      ui.tailnet({ state: 'login', url: url.href })
      return
    }
    if (status.state === 'running') {
      const nodes = status.exitNodes
        .filter((peer) => peer.address !== '')
        .map((peer) => ({
          name: label(peer),
          address: peer.address,
          offline: peer.online === false,
        }))
      ui.tailnet({ state: 'choose', nodes, choose })
      return
    }
    let message = 'Connecting to Tailscale…'
    if (status.state === 'needs-machine-auth') {
      message = 'Waiting for an administrator to approve the bomscan device.'
    } else if (status.error !== undefined) {
      message = 'Tailscale could not connect. Retrying…'
    }
    ui.tailnet({ state: 'waiting', message })
  }
  function cancel(): void {
    ready.reject(new Error('Tailscale setup cancelled.'))
  }
  ui.signal.throwIfAborted()
  const unsubscribe = client.on('status', update)
  ui.signal.addEventListener('abort', cancel, { once: true })
  update(client.status())
  return {
    ready: ready.promise,
    dispose: () => {
      ui.signal.removeEventListener('abort', cancel)
      unsubscribe()
    },
  }
}
