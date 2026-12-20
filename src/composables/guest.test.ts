import { expect, it, vi } from 'vitest'

it('routes the same dashboard to local scans, a running guest and back without contacting a server', async () => {
  vi.resetModules()
  vi.stubEnv('MODE', 'pages')
  vi.stubGlobal('navigator', {})
  const network = vi.spyOn(globalThis, 'fetch')
  try {
    const { apiRequest } = await import('./api-request.ts')
    const { guest, canRunLinux, direct, modeName, tailnet, routeUnavailable } =
      await import('./engine.ts')
    const { disconnect } = await import('./guest.ts')
    expect(canRunLinux).toBe(false)
    expect(direct.value).toBe(true)
    const stop = vi.fn<() => Promise<void>>(async () => {})
    const request = vi.fn<(path: string, init: RequestInit) => Promise<Response>>(async () =>
      Response.json({ runtime: { name: 'Bun' } }),
    )
    guest.value = { request, stop }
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
