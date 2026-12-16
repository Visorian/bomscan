import type { RepositoryCatalog } from '../shared/settings-model.ts'
/*
 * Lists the repositories to choose from, and connects a GitHub App through the browser: the
 * person authorizes it on GitHub, and the catalog then lists the installations they can see.
 */
import { discoverRepositories, discoverUserInstallations, verifyApp } from './github-catalog.ts'
import type { GitHubConnection } from './github-connect-data.ts'
import {
  beginAuthorization,
  callback,
  connectionCookie,
  connectionFingerprint,
  cookieValue,
  exchangeCode,
  nonce,
} from './github-connect-oauth.ts'
import type { PendingConnection } from './github-connect-oauth.ts'
import { GitHubError } from './github-error.ts'
import { SettingsError } from './settings-error.ts'

interface ConnectedCatalog {
  readonly catalog: RepositoryCatalog
  readonly expiresAt: number
  readonly fingerprint: string
}

const MAX_CONNECTIONS = 20
const CATALOG_TTL = 600_000
const UNAUTHORIZED = 401
const BAD_GATEWAY = 502

function connectionError(error: unknown): SettingsError {
  if (error instanceof SettingsError) {
    return error
  }
  if (error instanceof GitHubError && error.status === UNAUTHORIZED) {
    return new SettingsError('GitHub did not accept the saved credentials.')
  }
  return new SettingsError(
    'GitHub could not list the repositories. Check the saved connection and try again.',
    BAD_GATEWAY,
  )
}

export class GitHubConnector {
  readonly #read: () => GitHubConnection
  readonly #request: typeof fetch
  readonly #pending = new Map<string, PendingConnection>()
  readonly #catalogs = new Map<string, ConnectedCatalog>()

  public constructor(read: () => GitHubConnection, request: typeof fetch = fetch) {
    this.#read = read
    this.#request = request
  }

  #prune(): void {
    const now = Date.now()
    for (const [key, pending] of this.#pending) {
      if (pending.expiresAt <= now) {
        this.#pending.delete(key)
      }
    }
    for (const [key, result] of this.#catalogs) {
      if (result.expiresAt <= now) {
        this.#catalogs.delete(key)
      }
    }
  }

  /** Starts a browser authorization: the GitHub address to open and the cookie that binds it. */
  public async start(): Promise<{ readonly cookie: string; readonly url: string }> {
    try {
      this.#prune()
      if (this.#pending.size + this.#catalogs.size >= MAX_CONNECTIONS) {
        throw new SettingsError('Too many pending connections. Wait a few minutes and try again.')
      }
      const connection = this.#read()
      const result = beginAuthorization(connection)
      await verifyApp(connection, this.#request)
      this.#pending.set(result.state, result.pending)
      return { cookie: result.cookie, url: result.url }
    } catch (error) {
      throw connectionError(error)
    }
  }

  /** Completes a browser authorization from GitHub's callback; answers the session cookie. */
  public async complete(parameters: URLSearchParams, cookieHeader?: string): Promise<string> {
    this.#prune()
    const state = parameters.get('state') ?? ''
    const pending = this.#pending.get(state)
    if (state === '' || cookieValue(cookieHeader) !== state || pending === undefined) {
      throw new SettingsError(
        'This GitHub connection has expired or does not belong to this browser. Connect again.',
      )
    }
    this.#pending.delete(state)
    try {
      const connection = this.#read()
      if (pending.fingerprint !== connectionFingerprint(connection)) {
        throw new SettingsError('GitHub settings changed during authorization. Connect again.')
      }
      const code = parameters.get('code')
      if (parameters.has('error') || code === null || code === '') {
        throw new SettingsError('GitHub authorization was not completed. Connect again.')
      }
      const token = await exchangeCode(connection, code, pending.verifier, this.#request)
      const catalog = await discoverUserInstallations(connection, token, this.#request)
      const session = nonce()
      this.#catalogs.set(session, {
        catalog,
        expiresAt: Date.now() + CATALOG_TTL,
        fingerprint: pending.fingerprint,
      })
      return connectionCookie(session, callback(connection).protocol === 'https:')
    } catch (error) {
      throw connectionError(error)
    }
  }

  /** The repositories to choose from: the browser's authorized catalog, else the saved connection's. */
  public async repositories(cookieHeader?: string): Promise<RepositoryCatalog> {
    this.#prune()
    const connection = this.#read()
    const saved = this.#catalogs.get(cookieValue(cookieHeader))
    if (saved !== undefined && saved.fingerprint === connectionFingerprint(connection)) {
      return saved.catalog
    }
    try {
      return await discoverRepositories(connection, this.#request)
    } catch (error) {
      throw connectionError(error)
    }
  }
}
