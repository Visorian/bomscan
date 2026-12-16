import { fields, number, parse, string } from '../shared/json.ts'
import { GitHub, GitHubError } from './github.ts'
import { SettingsError } from './settings-error.ts'

const SECOND = 1000
const SLOW_DOWN = 5
const TIMEOUT = 30_000
const BAD_GATEWAY = 502
const UNAUTHORIZED = 401
const VERIFICATION_URI = 'https://github.com/login/device'
const EXPIRED = 'The GitHub code expired. Start sign-in again.'

interface Pending {
  readonly clientId: string
  readonly code: string
  readonly expiresAt: number
  interval: number
  nextPoll: number
}

interface Session {
  readonly token: string
  readonly login: string
  readonly expiresAt: number
}

function seconds(value: unknown): number {
  const result = number(value)
  if (!Number.isSafeInteger(result) || result <= 0) {
    throw new TypeError('Expected positive seconds.')
  }
  return result
}

function authorizationError(error: unknown): SettingsError {
  switch (error) {
    case 'expired_token': {
      return new SettingsError(EXPIRED)
    }
    case 'access_denied': {
      return new SettingsError('GitHub sign-in was declined.')
    }
    case 'device_flow_disabled': {
      return new SettingsError('Enable device flow in the GitHub OAuth App settings.')
    }
    default: {
      return new SettingsError(
        'GitHub could not authorize this request. Check the OAuth client ID.',
      )
    }
  }
}

/** One local server or Wasm guest. Neither the device code nor the access token goes into settings. */
export class GitHubDevice {
  readonly #clientId: string
  readonly #request: typeof fetch
  #session: Session | undefined
  #pending: Pending | undefined
  #attempt = 0

  public constructor(clientId?: string, request: typeof fetch = fetch) {
    this.#clientId = clientId?.trim() ?? ''
    this.#request = request
  }

  #current(): Session | undefined {
    if (this.#session && Date.now() >= this.#session.expiresAt) {
      this.#session = undefined
    }
    return this.#session
  }

  /** A delayed 401 must never clear a more recent sign-in. */
  public token(rejected?: string): string | undefined {
    if (rejected !== undefined && this.#session?.token === rejected) {
      this.#session = undefined
    }
    return this.#current()?.token
  }

  public status(): { configured: boolean; login: string | null } {
    return { configured: Boolean(this.#clientId), login: this.#current()?.login ?? null }
  }

  async #post(
    path: string,
    parameters: Record<string, string>,
  ): Promise<ReadonlyMap<string, unknown>> {
    const response = await this.#request(`https://github.com/login/${path}`, {
      body: new URLSearchParams(parameters),
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT),
    })
    const body = await response.text()
    if (!response.ok) {
      const error = new GitHubError(response.status, path, response.headers, body)
      if (error.rateLimited) {
        throw error
      }
    }
    const data = fields(parse(body))
    if (!response.ok && !data.has('error')) {
      throw authorizationError(undefined)
    }
    return data
  }

  #checkAttempt(attempt: number): void {
    if (attempt !== this.#attempt) {
      throw new SettingsError('This GitHub sign-in was cancelled.')
    }
  }

  async #start(input: unknown, attempt: number): Promise<unknown> {
    const clientId = this.#clientId || (typeof input === 'string' ? input.trim() : '')
    if (!clientId) {
      throw new SettingsError('Enter the client ID of a GitHub OAuth App with device flow enabled.')
    }
    const data = await this.#post('device/code', { client_id: clientId, scope: '' })
    this.#checkAttempt(attempt)
    if (data.has('error') || data.get('verification_uri') !== VERIFICATION_URI) {
      throw authorizationError(data.get('error'))
    }
    const userCode = string(data.get('user_code'))
    const interval = seconds(data.get('interval'))
    const expiresAt = Date.now() + seconds(data.get('expires_in')) * SECOND
    this.#pending = {
      clientId,
      code: string(data.get('device_code')),
      expiresAt,
      interval,
      nextPoll: Date.now() + interval * SECOND,
    }
    return { expiresAt, interval, userCode, verificationUri: VERIFICATION_URI }
  }

  async #signIn(token: string, attempt: number, expiresAt: number): Promise<string> {
    if (!token) {
      throw new SettingsError('GitHub did not return an access token.')
    }
    const github = new GitHub({ auth: 'token', personalAccessToken: token }, this.#request)
    try {
      const login = string(fields((await github.get('/user')).data).get('login'))
      if (!login) {
        throw new SettingsError('GitHub did not return an account for this token.')
      }
      this.#checkAttempt(attempt)
      if (Date.now() >= expiresAt) {
        throw new SettingsError('The GitHub session expired. Sign in again.')
      }
      this.#pending = undefined
      this.#session = { expiresAt, login, token }
      return login
    } finally {
      github.close()
    }
  }

  async #poll(attempt: number): Promise<unknown> {
    const pending = this.#pending
    if (!pending || Date.now() >= pending.expiresAt) {
      this.#pending = undefined
      throw new SettingsError(EXPIRED)
    }
    if (Date.now() < pending.nextPoll) {
      return { interval: pending.interval, login: null }
    }
    // Reserve this poll across awaits so a duplicate request cannot hit GitHub's rate limit.
    pending.nextPoll = Infinity
    const data = await this.#post('oauth/access_token', {
      client_id: pending.clientId,
      device_code: pending.code,
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    })
    this.#checkAttempt(attempt)
    const error = data.get('error')
    if (error === 'authorization_pending' || error === 'slow_down') {
      if (error === 'slow_down') {
        pending.interval = Math.max(
          pending.interval + SLOW_DOWN,
          seconds(data.get('interval') ?? SLOW_DOWN),
        )
      }
      pending.nextPoll = Date.now() + pending.interval * SECOND
      return { interval: pending.interval, login: null }
    }
    if (data.has('error') || data.get('token_type') !== 'bearer') {
      throw authorizationError(error)
    }
    if (data.get('scope') !== '') {
      throw new SettingsError('Use a GitHub OAuth App with no additional scopes for public access.')
    }
    const expiresAt = data.has('expires_in')
      ? Date.now() + seconds(data.get('expires_in')) * SECOND
      : Infinity
    const login = await this.#signIn(string(data.get('access_token')), attempt, expiresAt)
    return { interval: pending.interval, login }
  }

  public async update(value: unknown): Promise<unknown> {
    const body =
      typeof value === 'object' && value !== null && !Array.isArray(value) ? fields(value) : null
    const action = body?.get('action')
    if (action !== 'start' && action !== 'logout' && action !== 'poll') {
      throw new SettingsError('Expected a GitHub sign-in action.')
    }
    if (action !== 'poll') {
      this.#pending = undefined
      this.#attempt += 1
    }
    if (action === 'logout') {
      this.#session = undefined
      return this.status()
    }
    const attempt = this.#attempt
    try {
      if (action === 'start') {
        return await this.#start(body?.get('clientId'), attempt)
      }
      return await this.#poll(attempt)
    } catch (error) {
      if (attempt === this.#attempt) {
        this.#pending = undefined
      }
      if (error instanceof SettingsError) {
        throw error
      }
      if (error instanceof GitHubError && error.status === UNAUTHORIZED) {
        throw new SettingsError('GitHub could not verify the account. Sign in again.')
      }
      if (error instanceof GitHubError && error.rateLimited) {
        throw new SettingsError(error.message, error.status)
      }
      // Discard unexpected errors: a network or parsing error can contain credentials.
      throw new SettingsError('Could not complete GitHub sign-in. Try again.', BAD_GATEWAY)
    }
  }
}
