import { createReadStream } from 'node:fs'
import { readFile, realpath, stat } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { extname, join, resolve, sep } from 'node:path'

import type { ViteDevServer } from 'vite'

import { isLocalRequest, serveApi } from './api.ts'
import type { Services } from './api.ts'
import { prepareBody, sendBody } from './http-body.ts'
import type { Body } from './http-body.ts'

export interface ApplicationOptions {
  /** The checkout: `index.html` for development, `dist/` for the built client. */
  readonly root: string
  readonly services: Services
  /** The development server in middleware mode; null serves the built client. */
  readonly vite: ViteDevServer | null
}

type Handler = (request: IncomingMessage, response: ServerResponse) => Promise<void>

const httpStatus = {
  badRequest: 400,
  forbidden: 403,
  methodNotAllowed: 405,
  notFound: 404,
  ok: 200,
  unavailable: 503,
}
const mime: Readonly<Record<string, string>> = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
}
const compressible = new Set(['.css', '.js', '.svg'])
const ASSET_QUALITY = 9
const immutable = 'public, max-age=31536000, immutable'

function text(response: ServerResponse, code: number, message: string): void {
  response.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8' }).end(message)
}

/** The file inside `directory` that `pathname` names after resolving links, or null outside it. */
async function confined(directory: string, pathname: string): Promise<string | null> {
  try {
    const [base, file] = await Promise.all([
      realpath(directory),
      realpath(resolve(directory, `.${pathname}`)),
    ])
    return file.startsWith(`${base}${sep}`) ? file : null
  } catch {
    return null
  }
}

/** Serves the built client: the page, and hashed assets that never change under their names. */
function builtClient(directory: string): Handler {
  // Each hashed script and style is read and compressed once.
  const builtFiles = new Map<string, Promise<Body | null>>()

  async function load(file: string): Promise<Body | null> {
    try {
      return prepareBody(await readFile(file), ASSET_QUALITY)
    } catch {
      // Only files that exist are kept; a missing one is looked up again next time.
      builtFiles.delete(file)
      return null
    }
  }

  async function builtFile(file: string): Promise<Body | null> {
    let found = builtFiles.get(file)
    if (found === undefined) {
      found = load(file)
      builtFiles.set(file, found)
    }
    return await found
  }

  async function servePage(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const page = await readFile(join(directory, 'index.html')).catch(() => null)
    if (page === null) {
      text(response, httpStatus.unavailable, 'Build the web application with bun run build.')
      return
    }
    await sendBody(request, response, prepareBody(page), {
      'Cache-Control': 'no-store',
      'Content-Type': 'text/html; charset=utf-8',
    })
  }

  async function serveAsset(
    pathname: string,
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> {
    const file = await confined(directory, pathname)
    const info = file === null ? null : await stat(file).catch(() => null)
    if (file === null || info?.isFile() !== true) {
      text(response, httpStatus.notFound, 'Not found')
      return
    }
    const type = mime[extname(file)] ?? 'application/octet-stream'
    const built = compressible.has(extname(file)) ? await builtFile(file) : null
    if (built !== null) {
      await sendBody(request, response, built, { 'Cache-Control': immutable, 'Content-Type': type })
      return
    }
    response.writeHead(httpStatus.ok, {
      'Cache-Control': immutable,
      'Content-Length': info.size,
      'Content-Type': type,
    })
    if (request.method === 'HEAD') {
      response.end()
      return
    }
    createReadStream(file)
      .on('error', () => {
        response.destroy()
      })
      .pipe(response)
  }

  return async (request, response) => {
    const pathname = new URL(request.url ?? '/', 'http://localhost').pathname
    if (pathname === '/') {
      await servePage(request, response)
    } else if (pathname.startsWith('/assets/')) {
      let decoded: string
      try {
        decoded = decodeURIComponent(pathname)
      } catch {
        text(response, httpStatus.badRequest, 'Invalid path')
        return
      }
      await serveAsset(decoded, request, response)
    } else {
      text(response, httpStatus.notFound, 'Not found')
    }
  }
}

/** Serves the page through Vite, which transforms modules on request and pushes hot updates. */
function developmentClient(root: string, vite: ViteDevServer): Handler {
  return async (request, response) => {
    const url = request.url ?? '/'
    if (new URL(url, 'http://localhost').pathname === '/') {
      const template = await readFile(join(root, 'index.html'), 'utf8')
      await sendBody(request, response, prepareBody(await vite.transformIndexHtml(url, template)), {
        'Cache-Control': 'no-store',
        'Content-Type': 'text/html; charset=utf-8',
      })
      return
    }
    vite.middlewares(request, response, () => {
      text(response, httpStatus.notFound, 'Not found')
    })
  }
}

/** The whole HTTP application: local requests only, the JSON API, then the client. */
export function application(options: ApplicationOptions): Handler {
  const client =
    options.vite === null
      ? builtClient(resolve(options.root, 'dist'))
      : developmentClient(options.root, options.vite)
  return async (request, response) => {
    response.setHeader('X-Content-Type-Options', 'nosniff')
    if (!isLocalRequest(request)) {
      request.resume()
      text(response, httpStatus.forbidden, 'Local requests only.')
      return
    }
    if (await serveApi(request, response, options.services)) {
      return
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      request.resume()
      response.setHeader('Allow', 'GET, HEAD')
      text(response, httpStatus.methodNotAllowed, 'Method not allowed')
      return
    }
    await client(request, response)
  }
}
