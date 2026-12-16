/*
 * A GitHub App installs per account, so it reads each owner's repositories with a token of that
 * owner's installation. The installations are listed with the App's own token and read again when
 * an owner is missing, such as one the App was installed on since.
 */
import { createPrivateKey, sign } from 'node:crypto'

import { array, fields, number, string, timestamp } from '../shared/json.ts'
import { GitHubAccessError } from './github-access-error.ts'
import { GitHubError } from './github-error.ts'
import type { GitHubAppCredentials, Page } from './github.ts'

const SECOND = 1000
const CLOCK_SKEW_SECONDS = 60
const JWT_SECONDS = 540
// bomscan only reads, so each installation token is limited to reading what it needs, whatever
// more the App may be granted.
const READ_ONLY = { actions: 'read', contents: 'read', metadata: 'read' }

// Answers that deny access, as against a timeout, server error or rate limit, which may pass.
const UNAUTHORIZED = 401
const FORBIDDEN = 403
const NOT_FOUND = 404
const UNPROCESSABLE = 422
const DENIED = new Set([UNAUTHORIZED, FORBIDDEN, NOT_FOUND, UNPROCESSABLE])

/** A failed mint: GitHub's denial of `account` as a `GitHubAccessError`, anything else unchanged. */
function denial(account: string, error: unknown): unknown {
  return error instanceof GitHubError && DENIED.has(error.status) && !error.rateLimited
    ? new GitHubAccessError(account, error)
    : error
}

/** Sends one request with `token`, answering its page. */
type Send = (path: string, init: RequestInit, token: string) => Promise<Page>

/** An installation token and when it expires. */
interface Grant {
  readonly token: string
  readonly expiresAt: number
}

/** A short-lived token that authenticates as the App itself, signed with its private key. */
function githubAppToken(config: GitHubAppCredentials): string {
  const now = Math.floor(Date.now() / SECOND)
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url')
  const payload = Buffer.from(
    JSON.stringify({ exp: now + JWT_SECONDS, iat: now - CLOCK_SKEW_SECONDS, iss: config.appId }),
  ).toString('base64url')
  const unsigned = `${header}.${payload}`
  const signature = sign(
    'RSA-SHA256',
    Buffer.from(unsigned),
    createPrivateKey(config.privateKey),
  ).toString('base64url')
  return `${unsigned}.${signature}`
}

/** Each account the App is installed on, by lowercase login, with its installation ID. */
async function listInstallations(
  credentials: GitHubAppCredentials,
  send: Send,
  path = '/app/installations?per_page=100',
  found: ReadonlyMap<string, string> = new Map(),
): Promise<ReadonlyMap<string, string>> {
  const page = await send(path, { method: 'GET' }, githubAppToken(credentials))
  const listed = array(page.data).map((entry): [string, string] => {
    const data = fields(entry)
    const login = string(fields(data.get('account')).get('login'))
    return [login.toLowerCase(), String(number(data.get('id')))]
  })
  const all = new Map([...found, ...listed])
  if (page.next === path) {
    throw new Error('GitHub pagination repeated a cursor.')
  }
  return page.next === null ? all : await listInstallations(credentials, send, page.next, all)
}

class AppGrants {
  readonly #credentials: GitHubAppCredentials
  readonly #send: Send
  readonly #grants = new Map<string, Promise<Grant>>()
  // The account each current token was minted for.
  readonly #accounts = new Map<string, string>()
  #installations: Promise<ReadonlyMap<string, string>> | null = null

  public constructor(credentials: GitHubAppCredentials, send: Send) {
    this.#credentials = credentials
    this.#send = send
  }

  /** Forgets a token GitHub no longer accepts, so the next request mints its account's anew. */
  public revoke(token: string): void {
    const account = this.#accounts.get(token)
    this.#accounts.delete(token)
    if (account !== undefined) {
      this.#grants.delete(account)
    }
  }

  /** A current installation token for `owner`; concurrent requests share one. */
  public async token(owner: string | null): Promise<string> {
    if (owner === null) {
      throw new Error('A GitHub App request needs the repository owner it reads from.')
    }
    const account = owner.toLowerCase()
    const grant = await this.#held(account)
    if (grant.expiresAt > Date.now() + CLOCK_SKEW_SECONDS * SECOND) {
      return grant.token
    }
    this.#accounts.delete(grant.token)
    // Requests that find it expired together share the one replacement.
    const stored = this.#grants.get(account)
    if (stored !== undefined && (await stored) === grant) {
      this.#grants.delete(account)
    }
    const renewed = await this.#held(account)
    return renewed.token
  }

  /** The grant for `account`, minting one if none is stored or being minted. */
  async #held(account: string): Promise<Grant> {
    const stored = this.#grants.get(account)
    if (stored !== undefined) {
      return await stored
    }
    const minting = this.#mintShared(account)
    this.#grants.set(account, minting)
    return await minting
  }

  /** Mints a grant that concurrent requests share, and forgets it if minting fails. */
  async #mintShared(account: string): Promise<Grant> {
    try {
      return await this.#mint(account)
    } catch (error) {
      this.#grants.delete(account)
      if (error instanceof GitHubAccessError) {
        // A reinstalled App has a new installation ID, so list them again next time.
        this.#installations = null
      }
      throw error
    }
  }

  async #installation(account: string, fresh: boolean): Promise<string> {
    const known = await (fresh || this.#installations === null
      ? this.#readInstallations()
      : this.#installations)
    const id = known.get(account)
    if (id !== undefined) {
      return id
    }
    const listed = await this.#readInstallations()
    const installed = listed.get(account)
    if (installed === undefined) {
      throw new GitHubAccessError(account, new Error('the GitHub App is not installed there'))
    }
    return installed
  }

  async #readInstallations(): Promise<ReadonlyMap<string, string>> {
    const reading = listInstallations(this.#credentials, this.#send)
    this.#installations = reading
    try {
      return await reading
    } catch (error) {
      if (this.#installations === reading) {
        this.#installations = null
      }
      throw error
    }
  }

  async #mint(account: string, relisted = false): Promise<Grant> {
    try {
      const installation = await this.#installation(account, relisted)
      const result = await this.#send(
        `/app/installations/${installation}/access_tokens`,
        { body: JSON.stringify({ permissions: READ_ONLY }), method: 'POST' },
        githubAppToken(this.#credentials),
      )
      const data = fields(result.data)
      const token = string(data.get('token'))
      this.#accounts.set(token, account)
      return { expiresAt: timestamp(data.get('expires_at')), token }
    } catch (error) {
      // A reinstalled App has a new installation ID: read them again once before denying.
      if (!relisted && error instanceof GitHubError && error.status === NOT_FOUND) {
        return await this.#mint(account, true)
      }
      throw denial(account, error)
    }
  }
}

export { AppGrants, githubAppToken }
