import { once, setMaxListeners } from 'node:events'

import { array, fields, string } from '../shared/json.ts'
import { location, readLimited } from './github-download.ts'
import { GitHubError } from './github-error.ts'
import { AppGrants } from './github-grants.ts'

const API = 'https://api.github.com'
const API_VERSION = '2026-03-10'
const REQUEST_TIMEOUT = 30_000
const DOWNLOAD_TIMEOUT = 120_000
// Four requests in flight stay well below GitHub's secondary limit of 900 requests a minute.
const CONCURRENT_REQUESTS = 4
const UNAUTHORIZED = 401
const FORBIDDEN = 403
const NOT_FOUND = 404
const FOUND = 302
const NEXT_LINK = /;\s*rel="next"/u
const LINK_TARGET = /<(?<url>[^>]+)>/u
const REPOSITORY_PATH = /^\/repos\/(?<owner>[^/]+)\//u
const PUBLIC_READ =
  /^\/repos\/(?<name>[\w.-]+\/[\w.-]+)(?<resource>\/(?:branches|contents|git\/(?:blobs|commits|trees))\/.+)?$/u

interface GitHubAppCredentials {
  readonly appId: string
  readonly privateKey: string
}

/** Current session credential. A 401 identifies the rejected token so a newer login stays valid. */
type PublicToken = (rejected?: string) => string | undefined

type GitHubConfig =
  | { readonly auth: 'public'; readonly publicToken?: PublicToken | undefined }
  | ({ readonly auth: 'app' } & GitHubAppCredentials)
  | { readonly auth: 'token'; readonly personalAccessToken: string }

interface Page {
  readonly data: unknown
  readonly next: string | null
}

/** Reads a successful response; `location` takes the redirect a download answers with instead. */
type Reader<Result> = (response: Response) => Promise<Result>

function trustedUrl(path: string): URL {
  const url = new URL(path, API)
  if (url.origin !== API || url.username || url.password) {
    throw new Error('Refusing a GitHub link outside api.github.com.')
  }
  return url
}

async function pageOf(response: Response): Promise<Page> {
  const link = response.headers.get('link')
  const next = link
    ?.split(',')
    .find((part) => NEXT_LINK.test(part))
    ?.match(LINK_TARGET)?.groups?.['url']
  const data: unknown = await response.json()
  return { data, next: next === undefined ? null : trustedUrl(next).href }
}

/** The entries of a list page; a page of another shape fails saying GitHub returned it. */
function entriesOf(page: Page, field: string | undefined): unknown[] {
  try {
    return array(field === undefined ? page.data : fields(page.data).get(field))
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(`GitHub returned an unexpected list page: ${reason}`, { cause: error })
  }
}

/** The owner a REST path reads from: `/repos/{owner}/…`, else null. */
function pathOwner(path: string): string | null {
  return REPOSITORY_PATH.exec(trustedUrl(path).pathname)?.groups?.['owner'] ?? null
}

/** Reads the GitHub REST API anonymously, with a token, or as a GitHub App. */
class GitHub {
  readonly #abort = new AbortController()
  readonly #request: typeof fetch
  // Unlimited listeners: every request waiting for a free slot listens for the next release.
  readonly #released = new EventTarget()
  readonly #grants: AppGrants | null
  readonly #token: string | null
  readonly #publicToken: PublicToken | undefined
  readonly #verified = new Set<string>()
  #active = 0

  public constructor(config: GitHubConfig, request: typeof fetch = fetch) {
    this.#request = request
    this.#publicToken = config.auth === 'public' ? config.publicToken : undefined
    setMaxListeners(0, this.#released)
    if (config.auth === 'app') {
      this.#grants = new AppGrants(
        config,
        async (path, init, token) => await this.#send(path, init, token, pageOf),
      )
      this.#token = null
    } else {
      this.#grants = null
      this.#token = config.auth === 'token' ? config.personalAccessToken : null
    }
  }

  /** Public picks always use anonymous checkouts and skip Actions, even when signed in for API quota. */
  public get anonymous(): boolean {
    return this.#grants === null && this.#token === null
  }

  async #accessToken(owner: string | null): Promise<string | null> {
    return this.#grants === null ? this.#token : await this.#grants.token(owner)
  }

  /** Waits until fewer than the allowed requests are in flight. */
  async #slot(): Promise<void> {
    if (this.#active < CONCURRENT_REQUESTS) {
      // Reserve before yielding so simultaneous callers cannot all take the last slot.
      this.#active += 1
      return
    }
    await once(this.#released, 'release', { signal: this.#abort.signal })
    await this.#slot()
  }

  async #send<Result>(
    path: string,
    init: RequestInit,
    token: string | null,
    read: Reader<Result>,
  ): Promise<Result> {
    const url = trustedUrl(path)
    await this.#slot()
    try {
      return await this.#exchange(url, init, token, read)
    } finally {
      this.#active -= 1
      this.#released.dispatchEvent(new Event('release'))
    }
  }

  async #exchange<Result>(
    url: URL,
    init: RequestInit,
    token: string | null,
    read: Reader<Result>,
  ): Promise<Result> {
    const redirected = read === location
    const response = await this.#request(url, {
      ...init,
      headers: {
        Accept: 'application/vnd.github+json',
        ...(token === null ? {} : { Authorization: `Bearer ${token}` }),
        'Content-Type': 'application/json',
        'User-Agent': 'bomscan',
        'X-GitHub-Api-Version': API_VERSION,
      },
      redirect: redirected ? 'manual' : 'error',
      signal: AbortSignal.any([AbortSignal.timeout(REQUEST_TIMEOUT), this.#abort.signal]),
    })
    if (!response.ok && !(redirected && response.status === FOUND)) {
      const body = response.status === FORBIDDEN ? await response.text() : ''
      if (response.status !== FORBIDDEN) {
        await response.body?.cancel()
      }
      if (response.status === UNAUTHORIZED && token !== null) {
        // A revoked installation token, such as the App's removal from an account, is minted anew.
        this.#grants?.revoke(token)
        this.#publicToken?.(token)
      }
      throw new GitHubError(response.status, url.pathname, response.headers, body)
    }
    return await read(response)
  }

  /** Check metadata again on every refresh. A session token may have wider rights than a public pick. */
  async #getPublic(path: string): Promise<Page> {
    const pathname = trustedUrl(path).pathname
    const groups = PUBLIC_READ.exec(pathname)?.groups
    const name = groups?.['name']?.toLowerCase()
    const metadata = groups?.['resource'] === undefined
    if (name === undefined || (!metadata && !this.#verified.has(name))) {
      throw new Error('Public scans can only read verified public GitHub repositories.')
    }
    if (metadata) {
      this.#verified.delete(name)
    }
    const page = await this.#send(path, { method: 'GET' }, this.#publicToken?.() ?? null, pageOf)
    if (metadata) {
      const repo = fields(page.data)
      const visibility = repo.get('visibility')
      if (
        repo.get('private') !== false ||
        (visibility !== undefined && visibility !== 'public') ||
        string(repo.get('full_name')).toLowerCase() !== name
      ) {
        // Match an unsigned request so a broad token cannot reveal a private repository.
        throw new GitHubError(NOT_FOUND, pathname, new Headers(), '')
      }
      this.#verified.add(name)
    }
    return page
  }

  /** Reads a REST path; one outside `/repos/{owner}` names the `owner` whose installation reads. */
  public async get(path: string, owner = pathOwner(path)): Promise<Page> {
    if (this.anonymous) {
      return await this.#getPublic(path)
    }
    return await this.#send(path, { method: 'GET' }, await this.#accessToken(owner), pageOf)
  }

  /** Reads a file GitHub keeps in storage, such as a workflow artifact, up to `limit` bytes. */
  public async download(path: string, limit: number): Promise<Buffer> {
    const target = await this.#send(
      path,
      { method: 'GET' },
      await this.#accessToken(pathOwner(path)),
      location,
    )
    // The storage grant is in the URL, so the GitHub token is never sent there.
    const response = await this.#request(target, {
      redirect: 'error',
      signal: AbortSignal.any([AbortSignal.timeout(DOWNLOAD_TIMEOUT), this.#abort.signal]),
    })
    if (!response.ok) {
      await response.body?.cancel()
      throw new GitHubError(response.status, target.pathname, response.headers, '')
    }
    return await readLimited(response.body, limit)
  }

  /**
   * The token that reads `repository`, for a Git fetch of its contents. It goes into the fetch's
   * environment only, never into a command line, a checkout's configuration or a log.
   */
  public async contentsToken(repository: string): Promise<string | null> {
    return await this.#accessToken(repository.slice(0, repository.indexOf('/')))
  }

  public close(): void {
    this.#abort.abort()
  }

  /** Every page of a REST list, read as `owner`; `field` names the list in an object response. */
  public async list(
    path: string,
    field?: string,
    owner = pathOwner(path),
    visited: ReadonlySet<string> = new Set(),
  ): Promise<unknown[]> {
    const url = trustedUrl(path).href
    if (visited.has(url)) {
      throw new Error('GitHub pagination repeated a cursor.')
    }
    const page = await this.get(url, owner)
    const entries = entriesOf(page, field)
    // Each page names the next one, so pages are read in order.
    return page.next === null
      ? entries
      : [...entries, ...(await this.list(page.next, field, owner, new Set([...visited, url])))]
  }
}

export { CONCURRENT_REQUESTS, GitHub }
export { githubAppToken } from './github-grants.ts'
export { GitHubError } from './github-error.ts'
export type { GitHubAppCredentials, GitHubConfig, Page, PublicToken }
