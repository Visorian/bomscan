export const retryKey = 'bomscan-start-network'

export type GuestNetwork = { kind: 'relay'; endpoint: string } | { kind: 'tailscale' }

export interface ExitNode {
  readonly address: string
  readonly name: string
  readonly offline: boolean
}

/** Only information the browser UI needs. Never pass the SDK's node keys or peer list. */
export type Tailnet =
  | { state: 'waiting'; message: string }
  | { state: 'login'; url: string }
  | { state: 'choose'; nodes: ExitNode[]; choose: (address: string) => void }
  | { state: 'connected' | 'unavailable'; node: string }

/** The bridge between the dashboard and the optional Linux guest bundle. */
export interface GuestProgress {
  readonly step: (title: string) => void
  readonly detail: (text: string) => void
  readonly log: (line: string) => void
  readonly warn: (text: string) => void
  readonly fail: (text: string) => void
  readonly tailnet: (view: Tailnet) => void
  readonly signal: AbortSignal
}

export interface GuestSession {
  readonly network: GuestNetwork
  readonly request: (path: string, init: RequestInit) => Promise<Response>
  readonly stop: () => Promise<void>
}
