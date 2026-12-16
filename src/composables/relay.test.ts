import { expect, it, vi } from 'vitest'

import { relayAddress } from './relay.ts'

it('accepts a local or secure relay and rejects unsafe addresses supplied in a link', () => {
  expect(relayAddress('ws://127.0.0.1:8791')).toBe('ws://127.0.0.1:8791/')
  expect(relayAddress('wss://example.org/relay')).toBe('wss://example.org/relay')
  for (const address of [
    'ws://localhost.example.org/',
    'ws://192.168.1.1/',
    'https://example.org/',
    'wss://user:pass@example.org/',
    'wss://example.org/#ignored',
  ]) {
    expect(() => relayAddress(address)).toThrow('Use wss://')
  }
})

it('routes the same dashboard to local scans, a running guest and back without contacting a server', async () => {
  vi.resetModules()
  vi.stubEnv('MODE', 'pages')
  vi.stubGlobal('navigator', {})
  const network = vi.spyOn(globalThis, 'fetch')
  try {
    const { apiRequest } = await import('./api-request.ts')
    const { guest, canRunLinux, direct, modeName, tailnet, routeUnavailable } =
      await import('./engine.ts')
    const { disconnect } = await import('./relay.ts')
    expect(canRunLinux).toBe(false)
    expect(direct.value).toBe(true)
    const stop = vi.fn<() => Promise<void>>(async () => {})
    const request = vi.fn<(path: string, init: RequestInit) => Promise<Response>>(async () =>
      Response.json({ runtime: { name: 'Bun' } }),
    )
    guest.value = { network: { kind: 'tailscale' }, request, stop }
    expect(direct.value).toBe(false)
    expect(modeName.value).toBe('Tailscale')
    tailnet.value = { state: 'unavailable', node: 'router' }
    expect(routeUnavailable.value).toBe(true)
    await expect(apiRequest('/api/status')).resolves.toStrictEqual({ runtime: { name: 'Bun' } })
    expect(request).toHaveBeenCalledWith('/api/status', {})
    await disconnect()
    expect(stop).toHaveBeenCalledOnce()
    expect(routeUnavailable.value).toBe(false)
    expect(tailnet.value).toBeUndefined()
    expect(modeName.value).toBe('Direct')
    expect(direct.value).toBe(true)
    expect(network).not.toHaveBeenCalled()
  } finally {
    vi.unstubAllEnvs()
    vi.unstubAllGlobals()
    network.mockRestore()
    vi.resetModules()
  }
})
