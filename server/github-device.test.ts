import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import { GitHubDevice } from './github-device.ts'

const challenge = {
  device_code: 'secret-code',
  expires_in: 900,
  interval: 5,
  user_code: 'WXYZ-ABCD',
  verification_uri: 'https://github.com/login/device',
}
const grant = { access_token: 'oauth-token', scope: '', token_type: 'bearer' }
const poll = { action: 'poll' }
const start = { action: 'start', clientId: 'custom-client' }

function form(body: RequestInit['body']): Record<string, string> {
  if (!(body instanceof URLSearchParams)) {
    throw new TypeError('Expected a URL-encoded POST body.')
  }
  return Object.fromEntries(body)
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
})

afterEach(() => {
  vi.useRealTimers()
})

it('uses the configured client without scopes, respects GitHub backoff and expires its grant', async () => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(challenge))
    .mockResolvedValueOnce(Response.json({ error: 'authorization_pending' }))
    .mockResolvedValueOnce(Response.json({ error: 'slow_down', interval: 12 }))
    .mockResolvedValueOnce(Response.json({ ...grant, expires_in: 60 }))
    .mockResolvedValueOnce(Response.json({ login: 'octocat' }))
  const device = new GitHubDevice('operator-client', request)
  await device.update(start)
  expect(request.mock.calls[0]?.[0]).toBe('https://github.com/login/device/code')
  expect(form(request.mock.calls[0]?.[1]?.body)).toStrictEqual({
    client_id: 'operator-client',
    scope: '',
  })
  await device.update(poll)
  expect(request).toHaveBeenCalledTimes(1)
  vi.setSystemTime(Date.now() + 5_000)
  await expect(device.update(poll)).resolves.toStrictEqual({ interval: 5, login: null })
  expect(request.mock.calls[1]?.[0]).toBe('https://github.com/login/oauth/access_token')
  expect(form(request.mock.calls[1]?.[1]?.body)).toStrictEqual({
    client_id: 'operator-client',
    device_code: 'secret-code',
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
  })
  vi.setSystemTime(Date.now() + 5_000)
  await expect(device.update(poll)).resolves.toStrictEqual({ interval: 12, login: null })
  vi.setSystemTime(Date.now() + 11_000)
  await device.update(poll)
  expect(request).toHaveBeenCalledTimes(3)
  vi.setSystemTime(Date.now() + 1_000)
  await device.update(poll)
  expect(request.mock.calls[4]?.[0]).toHaveProperty('href', 'https://api.github.com/user')
  expect(new Headers(request.mock.calls[4]?.[1]?.headers).get('authorization')).toBe(
    'Bearer oauth-token',
  )
  expect(device.token('previous-token')).toBe('oauth-token')
  vi.setSystemTime(Date.now() + 60_000)
  expect(device.token()).toBeUndefined()
  expect(device.status()).toStrictEqual({ configured: true, login: null })
})

it.each([
  [{ ...grant, scope: 'repo' }, 'no additional scopes'],
  [{ error: 'access_denied' }, 'declined'],
  [{ error: 'expired_token' }, 'expired'],
] as const)('stops polling when GitHub reports %j', async (reply, message) => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(challenge))
    .mockResolvedValueOnce(Response.json(reply))
  const device = new GitHubDevice(undefined, request)
  await device.update(start)
  vi.setSystemTime(Date.now() + 5_000)
  await expect(device.update(poll)).rejects.toThrow(message)
  await expect(device.update(poll)).rejects.toThrow('expired')
  expect(request).toHaveBeenCalledTimes(2)
  expect(device.token()).toBeUndefined()
})

it('discards an authorization that completes after sign-out', async () => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(challenge))
    .mockResolvedValueOnce(Response.json(grant))
  const device = new GitHubDevice(undefined, request)
  request.mockImplementationOnce(async () => {
    await expect(device.update(poll)).resolves.toStrictEqual({ interval: 5, login: null })
    await device.update({ action: 'logout' })
    return Response.json({ login: 'octocat' })
  })
  await device.update(start)
  vi.setSystemTime(Date.now() + 5_000)
  await expect(device.update(poll)).rejects.toThrow('cancelled')
  expect(device.token()).toBeUndefined()
})

it('clears the account when GitHub rejects the active token', async () => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(challenge))
    .mockResolvedValueOnce(Response.json(grant))
    .mockResolvedValueOnce(Response.json({ login: 'octocat' }))
  const device = new GitHubDevice(undefined, request)
  await device.update(start)
  vi.setSystemTime(Date.now() + 5_000)
  await device.update(poll)
  expect(device.token(grant.access_token)).toBeUndefined()
  expect(device.status().login).toBeNull()
})

it('reports GitHub retry guidance without relaying the response body', async () => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValue(
      new Response('secret-code', { headers: { 'Retry-After': '60' }, status: 429 }),
    )
  const device = new GitHubDevice(undefined, request)
  await expect(device.update(start)).rejects.toMatchObject({
    message: 'GitHub 429 rate limit reading device/code; retry after 60 seconds',
    status: 429,
  })
})
