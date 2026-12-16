const FORBIDDEN = 403
const TOO_MANY_REQUESTS = 429
const SECOND = 1000
const RATE_LIMIT = /rate limit/iu

function retryGuidance(headers: Headers): string {
  const retry = headers.get('retry-after')
  if (retry !== null) {
    return `; retry after ${retry} seconds`
  }
  if (headers.get('x-ratelimit-remaining') !== '0') {
    return '; wait at least 60 seconds before retrying'
  }
  const reset = headers.get('x-ratelimit-reset')
  const resetTime = reset === null ? Number.NaN : Number(reset) * SECOND
  return Number.isFinite(resetTime) ? `; resets at ${new Date(resetTime).toISOString()}` : ''
}

export class GitHubError extends Error {
  public readonly status: number
  public readonly rateLimited: boolean

  public constructor(status: number, path: string, headers: Headers, body: string) {
    const rateLimited =
      status === TOO_MANY_REQUESTS ||
      (status === FORBIDDEN &&
        (headers.has('retry-after') ||
          headers.get('x-ratelimit-remaining') === '0' ||
          RATE_LIMIT.test(body)))
    const guidance = rateLimited || headers.has('retry-after') ? retryGuidance(headers) : ''
    super(`GitHub ${status}${rateLimited ? ' rate limit' : ''} reading ${path}${guidance}`)
    this.name = 'GitHubError'
    this.status = status
    this.rateLimited = rateLimited
  }
}
