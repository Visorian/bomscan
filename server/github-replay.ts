/*
 * Recorded GitHub exchanges and their replay. `scripts/record-github.ts` and
 * `scripts/record-image-artifacts.ts` record them from the real
 * API through the same code the app runs; tests answer the app's requests from them.
 */
import { array, fields, number, string } from '../shared/json.ts'

/**
 * Who a request authenticated as: the App itself, an owner's installation, or the token; `storage`
 * is a download from the storage GitHub redirected to, which carries its grant in the URL.
 */
type Identity = 'app' | 'storage' | 'token' | `installation:${string}`

interface Recording {
  readonly request: {
    readonly method: string
    readonly url: string
    readonly identity: Identity
    readonly body: unknown
  }
  readonly response: {
    readonly status: number
    readonly link: string | null
    /** Where a redirect points; recordings replace a storage URL and its grant with a placeholder. */
    readonly location: string | null
    readonly body: unknown
  }
}

/** The installation token a recording carries in place of the one GitHub minted for `account`. */
function installationToken(account: string): string {
  return `recorded-installation-token-${account}`
}

const installationPrefix = installationToken('')
const jwtShape = /^[\w-]+\.[\w-]+\.[\w-]+$/u
const bearer = /^Bearer /u

function identity(value: unknown): Identity {
  const text = string(value)
  if (
    text === 'app' ||
    text === 'storage' ||
    text === 'token' ||
    text.startsWith('installation:')
  ) {
    return text === 'app' || text === 'storage' || text === 'token'
      ? text
      : `installation:${text.slice('installation:'.length)}`
  }
  throw new TypeError('Invalid recorded identity.')
}

function parseRecordings(value: unknown): Recording[] {
  return array(value).map((entry) => {
    const data = fields(entry)
    const request = fields(data.get('request'))
    const response = fields(data.get('response'))
    const link = response.get('link')
    const location = response.get('location') ?? null
    return {
      request: {
        body: request.get('body') ?? null,
        identity: identity(request.get('identity')),
        method: string(request.get('method')),
        url: string(request.get('url')),
      },
      response: {
        body: response.get('body'),
        link: link === null ? null : string(link),
        location: location === null ? null : string(location),
        status: number(response.get('status')),
      },
    }
  })
}

function requestIdentity(authorization: string | null, token: string): Identity | null {
  if (authorization === null) {
    return 'storage'
  }
  const credential = authorization.replace(bearer, '')
  if (credential === token) {
    return 'token'
  }
  if (credential.startsWith(installationPrefix)) {
    return `installation:${credential.slice(installationPrefix.length)}`
  }
  return jwtShape.test(credential) ? 'app' : null
}

function requestBody(init: RequestInit | undefined): unknown {
  return typeof init?.body === 'string' ? JSON.parse(init.body) : null
}

/**
 * A fetch that answers from `recordings`, matching method, URL, identity and JSON body; `token`
 * stands for the token the recordings were made with. A request nobody recorded fails the test.
 */
function replayGitHub(recordings: readonly Recording[], token: string): typeof fetch {
  return async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    const method = init?.method ?? 'GET'
    const headers = new Headers(init?.headers)
    const who = requestIdentity(headers.get('authorization'), token)
    const body = JSON.stringify(requestBody(init))
    const found = recordings.find(
      (recording) =>
        recording.request.url === url &&
        recording.request.method === method &&
        recording.request.identity === who &&
        JSON.stringify(recording.request.body) === body,
    )
    if (found === undefined) {
      throw new Error(`No recorded GitHub response for ${method} ${url} as ${who ?? 'unknown'}.`)
    }
    const { response } = found
    if (response.location !== null) {
      return new Response(null, {
        headers: { Location: response.location },
        status: response.status,
      })
    }
    return await Promise.resolve(
      Response.json(response.body, {
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          ...(response.link === null ? {} : { Link: response.link }),
        },
        status: response.status,
      }),
    )
  }
}

export { installationToken, parseRecordings, replayGitHub }
export type { Identity, Recording }
