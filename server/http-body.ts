import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { promisify } from 'node:util'
import { brotliCompress, constants, gzip } from 'node:zlib'

const compressBrotli = promisify(brotliCompress)
const compressGzip = promisify(gzip)
// Below this, compressing saves less than its headers cost.
const MIN_COMPRESSED = 1024
const NOT_MODIFIED = 304
const OK = 200
type Encoding = 'br' | 'gzip'

/** A response body with its validator, compressed once per encoding on first use. */
interface Body {
  readonly etag: string
  readonly identity: Buffer
  readonly encoded: Map<Encoding, Promise<Buffer>>
  /** Brotli quality: higher for files that never change, lower for bodies built per request. */
  readonly quality: number
}

function prepareBody(content: Buffer | string, quality = 5): Body {
  const identity = typeof content === 'string' ? Buffer.from(content) : content
  const hash = createHash('sha1').update(identity).digest('base64url')
  return { encoded: new Map(), etag: `"${hash}"`, identity, quality }
}

// The client's preferred encoding we offer, ignoring any it refuses with q=0.
function negotiate(request: IncomingMessage): Encoding | null {
  const accepted = new Set(
    (request.headers['accept-encoding'] ?? '')
      .split(',')
      .map((entry) => entry.trim().split(';'))
      .filter(([, quality]) => quality?.trim() !== 'q=0')
      .map(([name]) => name?.trim().toLowerCase()),
  )
  if (accepted.has('br')) {
    return 'br'
  }
  return accepted.has('gzip') ? 'gzip' : null
}

async function encoded(content: Body, encoding: Encoding): Promise<Buffer> {
  let result = content.encoded.get(encoding)
  if (result === undefined) {
    result =
      encoding === 'br'
        ? compressBrotli(content.identity, {
            params: { [constants.BROTLI_PARAM_QUALITY]: content.quality },
          })
        : compressGzip(content.identity)
    content.encoded.set(encoding, result)
  }
  return await result
}

/** Sends the body compressed when the client accepts it, or 304 when its copy is current. */
async function sendBody(
  request: IncomingMessage,
  response: ServerResponse,
  content: Body,
  headers: Readonly<Record<string, string>>,
): Promise<void> {
  const common = { ...headers, ETag: content.etag, Vary: 'Accept-Encoding' }
  const known = request.headers['if-none-match']?.split(',').map((tag) => tag.trim()) ?? []
  if (known.includes(content.etag)) {
    response.writeHead(NOT_MODIFIED, common).end()
    return
  }
  const encoding = content.identity.length < MIN_COMPRESSED ? null : negotiate(request)
  const data = encoding === null ? content.identity : await encoded(content, encoding)
  response.writeHead(OK, {
    ...common,
    'Content-Length': data.length,
    ...(encoding === null ? {} : { 'Content-Encoding': encoding }),
  })
  response.end(request.method === 'HEAD' ? undefined : data)
}

export { prepareBody, sendBody }
export type { Body }
