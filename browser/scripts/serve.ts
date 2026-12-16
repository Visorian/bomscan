/*
 * Serves browser/dist on http://localhost:8790 as a static host such as GitHub Pages would: no
 * isolation headers (the service worker adds them), single byte ranges with a stable ETag, and
 * revalidation through If-None-Match and If-Range.
 */
import { stat } from 'node:fs/promises'
import { extname, join, normalize, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const root = fileURLToPath(new URL('../dist', import.meta.url))
const RANGE = /^bytes=(?<start>\d*)-(?<end>\d*)$/u
const TYPES: ReadonlyMap<string, string> = new Map([
  ['.css', 'text/css; charset=utf-8'],
  ['.woff2', 'font/woff2'],
  ['.erofs', 'application/octet-stream'],
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.md', 'text/markdown; charset=utf-8'],
  ['.png', 'image/png'],
  ['.svg', 'image/svg+xml'],
  ['.gz', 'application/gzip'],
  ['.wasm', 'application/wasm'],
])
const NOT_FOUND = 404
const NOT_MODIFIED = 304
const PARTIAL = 206
const UNSATISFIABLE = 416

const { values } = parseArgs({ options: { port: { type: 'string' } } })
const port = Number(values.port ?? 8790)

/** The file a URL path names below dist/, or null when it leaves it. */
function fileOf(pathname: string): string | null {
  const path = normalize(decodeURIComponent(pathname === '/' ? '/index.html' : pathname))
  const file = join(root, path)
  return file.startsWith(`${root}${sep}`) ? file : null
}

/** The byte range a Range header asks for, `null` for the whole file, or 'invalid'. */
function rangeOf(header: string, size: number): { start: number; end: number } | 'invalid' | null {
  const groups = RANGE.exec(header.trim())?.groups
  const first = groups?.['start'] ?? ''
  const last = groups?.['end'] ?? ''
  if (first === '' && last === '') {
    return null
  }
  const start = first === '' ? Math.max(0, size - Number(last)) : Number(first)
  const end = first === '' || last === '' ? size - 1 : Math.min(Number(last), size - 1)
  return start > end || start >= size ? 'invalid' : { end, start }
}

async function answer(request: Request): Promise<Response> {
  const file = fileOf(new URL(request.url).pathname)
  const info = file === null ? null : await stat(file).catch(() => null)
  if (file === null || info === null || !info.isFile()) {
    return new Response('Not found\n', { status: NOT_FOUND })
  }
  const etag = `"${info.size.toString(16)}-${Math.floor(info.mtimeMs).toString(16)}"`
  const headers = new Headers({
    'accept-ranges': 'bytes',
    'cache-control': 'no-cache',
    'content-type': TYPES.get(extname(file)) ?? 'application/octet-stream',
    etag,
    'last-modified': info.mtime.toUTCString(),
  })
  if (request.headers.get('if-none-match') === etag) {
    return new Response(null, { headers, status: NOT_MODIFIED })
  }
  const ifRange = request.headers.get('if-range')
  const header = request.headers.get('range')
  const range =
    header === null || (ifRange !== null && ifRange !== etag) ? null : rangeOf(header, info.size)
  if (range === 'invalid') {
    headers.set('content-range', `bytes */${String(info.size)}`)
    return new Response(null, { headers, status: UNSATISFIABLE })
  }
  if (range === null) {
    return new Response(Bun.file(file), { headers })
  }
  headers.set(
    'content-range',
    `bytes ${String(range.start)}-${String(range.end)}/${String(info.size)}`,
  )
  return new Response(Bun.file(file).slice(range.start, range.end + 1), {
    headers,
    status: PARTIAL,
  })
}

Bun.serve({ fetch: answer, hostname: '127.0.0.1', port })
process.stdout.write(`bomscan browser build: http://localhost:${String(port)}/\n`)
