import { fields } from '../../shared/json.ts'
import { pages } from './engine.ts'

export interface ApiRequest {
  readonly method?: 'POST' | 'PUT' | 'DELETE'
  readonly body?: unknown
  readonly signal?: AbortSignal
}

/** The message of a refused request: the server's own, else one with the status. */
function failure(body: unknown, status: number): string {
  try {
    const message = fields(body).get('error')
    if (typeof message === 'string') {
      return message
    }
  } catch {
    // Not a JSON object, such as a proxy's error page.
  }
  return `The server answered ${status}.`
}

/** Sends a request to bomscan's API and answers its JSON, or throws the server's message. */
export async function apiRequest(path: string, options: ApiRequest = {}): Promise<unknown> {
  if (pages) {
    const { directApi } = await import('../../browser/loader/direct.ts')
    return await directApi(path, options)
  }
  const init: RequestInit = {
    ...(options.method === undefined
      ? {}
      : {
          body: JSON.stringify(options.body ?? {}),
          headers: { 'Content-Type': 'application/json' },
          method: options.method,
        }),
    ...(options.signal === undefined ? {} : { signal: options.signal }),
  }
  const response = await fetch(path, init)
  const body: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    throw new Error(failure(body, response.status))
  }
  return body
}
