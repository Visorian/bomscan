import type { IncomingMessage, ServerResponse } from 'node:http'

import type { Database } from '@tursodatabase/database'

import { fields, parse } from '../shared/json.ts'
import { computedSettings, updateComputedSettings } from './computed-api.ts'
import type { ComputedEngine } from './computed-engine.ts'
import { findingsFeed } from './findings-feed.ts'
import { resetFindings } from './findings.ts'
import type { GitHubConnector } from './github-connect.ts'
import type { GitHubDevice } from './github-device.ts'
import {
  deleteImportedTarget,
  importTarget,
  listImportedTargets,
  MAX_IMPORT_BODY_BYTES,
} from './import-targets.ts'
import type { OciSbomRunner } from './import-targets.ts'
import {
  inventoryMappings,
  inventoryOverview,
  inventorySearch,
  selectedStored,
  updateInventoryMappings,
} from './inventory-api.ts'
import type { OsvScanner } from './osv-scanner.ts'
import type { Refresher } from './refresh.ts'
import { SettingsError } from './settings-error.ts'
import type { SettingsService } from './settings.ts'
import { applicationStatus } from './status.ts'

const status = {
  badRequest: 400,
  conflict: 409,
  forbidden: 403,
  methodNotAllowed: 405,
  notFound: 404,
  ok: 200,
  seeOther: 303,
  tooLarge: 413,
}
const maxBodyBytes = 65_536

const localHosts = new Set(['localhost', '127.0.0.1', '[::1]'])

/** What the API reads and changes. */
interface Services {
  readonly database: Database
  readonly settings: SettingsService
  readonly connector: GitHubConnector
  readonly device?: GitHubDevice
  readonly refresher: Refresher
  /** The engine computed SBOMs and OCI SBOM imports run with. */
  readonly engine: ComputedEngine
  /** The scanner imported targets match against OSV with. */
  readonly scanner?: () => Promise<OsvScanner>
  /** Optional override for OCI SBOM resolution in tests. */
  readonly ociSbom?: OciSbomRunner
}

interface Exchange {
  readonly request: IncomingMessage
  readonly response: ServerResponse
  readonly services: Services
}

/** Answers the response body, or a promise of it. */
type Handler = (exchange: Exchange) => unknown

interface Route {
  readonly GET?: Handler
  readonly PUT?: Handler
  readonly POST?: Handler
  readonly DELETE?: Handler
}

function isLocalRequest(request: IncomingMessage): boolean {
  try {
    const host = new URL(`http://${request.headers.host ?? ''}`)
    return localHosts.has(host.hostname) && !host.username && !host.password
  } catch {
    return false
  }
}

/** A change may come only from this page: a JSON request from the same local origin. */
function isSameOriginJsonRequest(request: IncomingMessage): boolean {
  const { origin } = request.headers
  return (
    isLocalRequest(request) &&
    (origin === undefined || origin === `http://${request.headers.host ?? ''}`) &&
    request.headers['content-type'] === 'application/json'
  )
}

function json(response: ServerResponse, code: number, value: unknown, head = false): void {
  response.writeHead(code, {
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
  })
  response.end(head ? undefined : JSON.stringify(value))
}

async function readJson(request: IncomingMessage, limit = maxBodyBytes): Promise<unknown> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of request) {
    const part: unknown = chunk
    if (!Buffer.isBuffer(part)) {
      throw new SettingsError('Expected a JSON request body.')
    }
    size += part.length
    if (size > limit) {
      request.resume()
      throw new SettingsError('The request is too large.', status.tooLarge)
    }
    chunks.push(part)
  }
  try {
    return parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw new SettingsError('The request must contain valid JSON.', status.badRequest)
  }
}

function redirect(response: ServerResponse, location: string, cookie?: string): void {
  response
    .writeHead(status.seeOther, {
      'Cache-Control': 'no-store',
      Location: location,
      'Referrer-Policy': 'no-referrer',
      ...(cookie === undefined ? {} : { 'Set-Cookie': cookie }),
    })
    .end()
}

/** Only an empty object requests everything. A stale or malformed pick must never widen a scan. */
async function refreshTarget(body: unknown, services: Services): Promise<string | undefined> {
  const data =
    typeof body === 'object' && body !== null && !Array.isArray(body) ? fields(body) : null
  if (data?.size === 0) {
    return undefined
  }
  const repository = data?.get('repository')
  if (data?.size !== 1 || typeof repository !== 'string' || repository === '') {
    throw new SettingsError('Send an empty object or the name of one repository.')
  }
  const name = repository.toLowerCase()
  const selection = services.settings.selection()
  // An explicit selection can be refreshed before the first read. Whole-owner selections
  // and imported targets must name a repository the Findings page already knows.
  if (
    !selection.repositories.includes(name) &&
    selection.publicRepositories?.includes(name) !== true &&
    !(await selectedStored(services)).includes(name)
  ) {
    throw new SettingsError(
      'This repository or imported target is no longer selected.',
      status.notFound,
    )
  }
  return name
}

function githubDevice(services: Services): GitHubDevice {
  if (!services.device) {
    throw new SettingsError('GitHub sign-in is unavailable.', status.notFound)
  }
  return services.device
}

const routes: ReadonlyMap<string, Route> = new Map<string, Route>([
  [
    '/api/health',
    {
      GET: async ({ services }) => {
        await services.database.get('SELECT count(*) FROM application_settings')
        return { database: 'turso', status: 'ok' }
      },
    },
  ],
  [
    '/api/status',
    {
      GET: ({ services }) => applicationStatus(services.settings, services.device?.status().login),
    },
  ],
  [
    '/api/settings',
    {
      GET: ({ services }) => services.settings.read(),
      PUT: async ({ request, services }) => await services.settings.save(await readJson(request)),
    },
  ],
  [
    '/api/refresh',
    {
      GET: ({ services }) => services.refresher.status(),
      // Starts a refresh unless one runs; GET reports it and its outcome.
      POST: async ({ request, services }) => {
        const repository = await refreshTarget(await readJson(request), services)
        const started = services.refresher.start('api', repository)
        const current = services.refresher.status()
        if (!started && current.running?.repository !== repository) {
          throw new SettingsError(
            'A different refresh is already running. Try again when it finishes.',
            status.conflict,
          )
        }
        return current
      },
    },
  ],
  ['/api/inventory', { GET: async ({ services }) => await inventoryOverview(services) }],
  [
    '/api/inventory/search',
    { GET: async ({ request, services }) => await inventorySearch(services, request.url ?? '/') },
  ],
  [
    '/api/inventory/mappings',
    {
      GET: async ({ services }) => await inventoryMappings(services),
      PUT: async ({ request, services }) =>
        await updateInventoryMappings(services, await readJson(request)),
    },
  ],
  [
    '/api/computed',
    {
      GET: async ({ services }) => await computedSettings(services),
      PUT: async ({ request, services }) =>
        await updateComputedSettings(services, await readJson(request)),
    },
  ],
  [
    '/api/imports',
    {
      DELETE: async ({ request, services }) => {
        const body = await readJson(request)
        const queryName = new URL(request.url ?? '/', 'http://localhost').searchParams.get('name')
        const bodyFields =
          typeof body === 'object' && body !== null && !Array.isArray(body) ? fields(body) : null
        const targetName = bodyFields?.get('name') ?? bodyFields?.get('target') ?? queryName
        return await deleteImportedTarget(services.database, targetName)
      },
      GET: async ({ services }) => await listImportedTargets(services.database),
      POST: async ({ request, services }) =>
        await importTarget(
          {
            database: services.database,
            engine: services.engine,
            ...(services.ociSbom === undefined ? {} : { ociSbom: services.ociSbom }),
            ...(services.scanner === undefined ? {} : { scanner: services.scanner }),
          },
          await readJson(request, MAX_IMPORT_BODY_BYTES),
        ),
    },
  ],
  [
    '/api/findings',
    {
      DELETE: async ({ request, services }) => {
        const repository = await refreshTarget(await readJson(request), services)
        if (repository === undefined) {
          throw new SettingsError('Name one repository or imported target to reset.')
        }
        // A running refresh would write findings back while they are removed.
        if (services.refresher.status().running !== null) {
          throw new SettingsError('Wait for the running refresh to finish.', status.conflict)
        }
        await resetFindings(services.database, repository)
        return {}
      },
      GET: async ({ services }) =>
        await findingsFeed(services.database, services.settings.selection()),
    },
  ],
  [
    '/api/github/device',
    {
      GET: ({ services }) => githubDevice(services).status(),
      POST: async ({ request, services }) =>
        await githubDevice(services).update(await readJson(request)),
    },
  ],
  [
    '/api/github/repositories',
    {
      GET: async ({ request, services }) =>
        await services.connector.repositories(request.headers.cookie),
    },
  ],
  [
    '/api/github/connect',
    {
      POST: async ({ request, response, services }) => {
        request.resume()
        const result = await services.connector.start()
        response.setHeader('Set-Cookie', result.cookie)
        return { url: result.url }
      },
    },
  ],
])

/** GitHub sends the browser back here after authorization; the page then shows the result. */
async function completeAuthorization(
  request: IncomingMessage,
  response: ServerResponse,
  connector: GitHubConnector,
): Promise<void> {
  request.resume()
  try {
    const parameters = new URL(request.url ?? '/', 'http://localhost').searchParams
    const cookie = await connector.complete(parameters, request.headers.cookie)
    redirect(response, '/#repositories', cookie)
  } catch {
    redirect(response, '/?github_error=authorization_failed#repositories')
  }
}

function allowed(route: Route): string {
  return [
    ...(route.GET === undefined ? [] : ['GET', 'HEAD']),
    ...(route.PUT === undefined ? [] : ['PUT']),
    ...(route.POST === undefined ? [] : ['POST']),
    ...(route.DELETE === undefined ? [] : ['DELETE']),
  ].join(', ')
}

function handlerFor(route: Route, method: string | undefined): Handler | undefined {
  if (method === 'GET' || method === 'HEAD') {
    return route.GET
  }
  if (method === 'PUT') {
    return route.PUT
  }
  if (method === 'POST') {
    return route.POST
  }
  return method === 'DELETE' ? route.DELETE : undefined
}

/** Answers every `/api` request, or returns false for other paths. */
async function serveApi(
  request: IncomingMessage,
  response: ServerResponse,
  services: Services,
): Promise<boolean> {
  const { pathname } = new URL(request.url ?? '/', 'http://localhost')
  if (pathname !== '/api' && !pathname.startsWith('/api/')) {
    return false
  }
  const read = request.method === 'GET' || request.method === 'HEAD'
  if (!isLocalRequest(request) || (!read && !isSameOriginJsonRequest(request))) {
    request.resume()
    json(response, status.forbidden, {
      error: read ? 'Local requests only.' : 'Changes require a same-origin JSON request.',
    })
    return true
  }
  if (pathname === '/api/github/callback' && request.method === 'GET') {
    await completeAuthorization(request, response, services.connector)
    return true
  }
  const route = routes.get(pathname)
  const handler = route === undefined ? undefined : handlerFor(route, request.method)
  if (route === undefined || handler === undefined) {
    request.resume()
    if (route !== undefined) {
      response.setHeader('Allow', allowed(route))
    }
    json(response, route === undefined ? status.notFound : status.methodNotAllowed, {
      error: route === undefined ? 'Not found.' : 'Method not allowed.',
    })
    return true
  }
  try {
    json(
      response,
      status.ok,
      await handler({ request, response, services }),
      request.method === 'HEAD',
    )
  } catch (error) {
    if (!(error instanceof SettingsError)) {
      throw error
    }
    response.removeHeader('Set-Cookie')
    // A named error, such as the search's, says which kind of request was refused.
    const code = 'code' in error && typeof error.code === 'string' ? { code: error.code } : {}
    json(response, error.status, { error: error.message, ...code }, request.method === 'HEAD')
  }
  return true
}

export { isLocalRequest, serveApi }
export type { Services }
