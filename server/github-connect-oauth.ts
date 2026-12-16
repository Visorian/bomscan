/* Browser authorization of a GitHub App, with PKCE and a state bound to this browser's cookie. */
import { createHash, randomBytes } from 'node:crypto'

import { fields, string } from '../shared/json.ts'
import type { GitHubConnection } from './github-connect-data.ts'
import { SettingsError } from './settings-error.ts'

const NONCE_BYTES = 32
const STATE_SECONDS = 600
const MILLISECONDS = 1000
const COOKIE_NAME = 'bomscan-github-connect'
const REQUEST_TIMEOUT = 30_000

interface PendingConnection {
  readonly expiresAt: number
  readonly fingerprint: string
  readonly verifier: string
}

function callback(connection: GitHubConnection): URL {
  const url = URL.parse(connection.callbackUrl)
  if (url === null) {
    throw new SettingsError('Save the callback URL before connecting GitHub.')
  }
  return url
}

/** Identifies the saved connection, so an authorization started with other settings is refused. */
function connectionFingerprint(connection: GitHubConnection): string {
  return createHash('sha256')
    .update(
      JSON.stringify([
        connection.auth,
        connection.appId,
        connection.clientId,
        connection.clientSecret,
        connection.privateKey,
        connection.personalAccessToken,
        connection.callbackUrl,
      ]),
    )
    .digest('hex')
}

function connectionCookie(value: string, secure: boolean): string {
  return `${COOKIE_NAME}=${value}; Path=/api/github; HttpOnly; SameSite=Lax; Max-Age=${STATE_SECONDS}${secure ? '; Secure' : ''}`
}

function cookieValue(header: string | undefined): string {
  return (
    header
      ?.split(';')
      .map((part) => part.trim())
      .find((part) => part.startsWith(`${COOKIE_NAME}=`))
      ?.slice(COOKIE_NAME.length + 1) ?? ''
  )
}

function nonce(): string {
  return randomBytes(NONCE_BYTES).toString('base64url')
}

function beginAuthorization(connection: GitHubConnection): {
  readonly cookie: string
  readonly pending: PendingConnection
  readonly state: string
  readonly url: string
} {
  if (connection.auth !== 'app' || !connection.clientId || connection.clientSecret === null) {
    throw new SettingsError('Save the App client ID and client secret before connecting GitHub.')
  }
  const redirect = callback(connection)
  const state = nonce()
  const verifier = nonce()
  const url = new URL('https://github.com/login/oauth/authorize')
  url.search = new URLSearchParams({
    client_id: connection.clientId,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
    redirect_uri: redirect.href,
    state,
  }).toString()
  return {
    cookie: connectionCookie(state, redirect.protocol === 'https:'),
    pending: {
      expiresAt: Date.now() + STATE_SECONDS * MILLISECONDS,
      fingerprint: connectionFingerprint(connection),
      verifier,
    },
    state,
    url: url.href,
  }
}

/** Exchanges the authorization code for a user token that lists the App's installations. */
async function exchangeCode(
  connection: GitHubConnection,
  code: string,
  verifier: string,
  request: typeof fetch,
): Promise<string> {
  const response = await request('https://github.com/login/oauth/access_token', {
    body: new URLSearchParams({
      client_id: connection.clientId,
      client_secret: connection.clientSecret ?? '',
      code,
      code_verifier: verifier,
      redirect_uri: callback(connection).href,
    }),
    headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT),
  })
  if (!response.ok) {
    await response.body?.cancel()
    throw new SettingsError(
      'GitHub could not authorize this connection. Check the App client settings and try again.',
    )
  }
  const data = fields(await response.json())
  if (data.get('error') !== undefined || data.get('token_type') !== 'bearer') {
    throw new SettingsError(
      'GitHub did not authorize this connection. Check the App client settings and try again.',
    )
  }
  return string(data.get('access_token'))
}

export {
  beginAuthorization,
  callback,
  connectionCookie,
  connectionFingerprint,
  cookieValue,
  exchangeCode,
  nonce,
}
export type { PendingConnection }
