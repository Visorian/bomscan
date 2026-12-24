import { execFileSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { once } from 'node:events'
import { mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { createServer, IncomingMessage, request as httpRequest } from 'node:http'
import type { Server, ServerResponse } from 'node:http'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { createServer as createViteServer } from 'vite'
import { afterAll, beforeAll, expect, it, vi } from 'vitest'

import { fields, parse, string } from '../shared/json.ts'
import type { Services } from './api.ts'
import { engineFromEnvironment } from './computed-engine.ts'
import { openDatabase } from './database.ts'
import { GitHubConnector } from './github-connect.ts'
import { GitHubDevice } from './github-device.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { application } from './http.ts'
import type { ApplicationOptions } from './http.ts'
import { deleteImportedTarget, importTarget } from './import-targets.ts'
import { OSV_SCANNER, provideOsvScanner } from './osv-scanner.ts'
import { Refresher } from './refresh.ts'
import { createSettingsService } from './settings.ts'

const repository = fileURLToPath(new URL('..', import.meta.url))
const token = 'replayed-personal-access-token'
let directory = ''
let database: Database
let services: Services

/** The API's services over the test database, reading GitHub from the named recordings. */
/** The first refresh in a fresh checkout downloads the pinned osv-scanner (about 57 MB). */
const firstScannerDownload = 120_000

async function servicesWith(...names: readonly string[]): Promise<Services> {
  const recorded = await Promise.all(
    names.map(async (name) =>
      parseRecordings(
        parse(await readFile(new URL(`fixtures/github/${name}`, import.meta.url), 'utf8')),
      ),
    ),
  )
  const request = replayGitHub(recorded.flat(), token)
  const settings = await createSettingsService(database, join(directory, '.data'), request)
  return {
    connector: new GitHubConnector(() => settings.connection(), request),
    database,
    engine: engineFromEnvironment(repository, join(directory, '.data')),
    refresher: new Refresher({
      database,
      request,
      scanner: async () => await provideOsvScanner(join(repository, '.data', 'tools')),
      settings,
    }),
    settings,
  }
}

async function listen(options: ApplicationOptions): Promise<{ base: string; server: Server }> {
  const handle = application(options)
  async function respond(request: IncomingMessage, response: ServerResponse): Promise<void> {
    try {
      await handle(request, response)
    } catch {
      response.writeHead(500).end()
    }
  }
  const server = createServer((request, response) => {
    void respond(request, response)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (address === null || typeof address === 'string') {
    throw new TypeError('The test server has no TCP address.')
  }
  return { base: `http://127.0.0.1:${address.port}`, server }
}

async function close(server: Server): Promise<void> {
  server.closeAllConnections()
  await new Promise((resolve) => {
    server.close(resolve)
  })
}

async function json(url: string): Promise<unknown> {
  const response = await fetch(url)
  const body: unknown = await response.json()
  return body
}

/** The status of a request with a Host header that fetch would not send. */
async function statusFor(base: string, path: string, host: string): Promise<number> {
  const outgoing = httpRequest(`${base}${path}`, { headers: { host } })
  outgoing.end()
  const events: readonly unknown[] = await once(outgoing, 'response')
  const [response] = events
  if (!(response instanceof IncomingMessage)) {
    throw new TypeError('Invalid HTTP response')
  }
  response.resume()
  await once(response, 'end')
  return response.statusCode ?? 0
}

async function statuses(base: string, paths: readonly string[]): Promise<number[]> {
  return await Promise.all(paths.map(async (path) => (await fetch(`${base}${path}`)).status))
}

beforeAll(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-http-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  const assets = join(directory, 'dist', 'assets')
  await mkdir(assets, { recursive: true })
  await writeFile(join(directory, 'dist', 'index.html'), '<h1>bomscan</h1>')
  await writeFile(join(assets, 'client.js'), `console.log(${JSON.stringify('client'.repeat(400))})`)
  await writeFile(join(directory, 'private.txt'), 'private')
  await symlink(join(directory, 'private.txt'), join(assets, 'escape.txt'))
  database = await openDatabase(join(directory, '.data', 'bomscan.db'))
  services = await servicesWith()
}, 60_000)

afterAll(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
}, 60_000)

it(
  'serves the built page, compressed assets and the status from the database',
  async () => {
    const { base, server } = await listen({ root: directory, services, vite: null })
    try {
      const page = await fetch(`${base}/`)
      expect(page.headers.get('cache-control')).toBe('no-store')
      await expect(page.text()).resolves.toBe('<h1>bomscan</h1>')
      const asset = await fetch(`${base}/assets/client.js`, {
        headers: { 'Accept-Encoding': 'gzip' },
      })
      expect(asset.headers.get('content-encoding')).toBe('gzip')
      expect(asset.headers.get('cache-control')).toContain('immutable')
      await expect(asset.text()).resolves.toContain('client')
      await expect(json(`${base}/api/health`)).resolves.toStrictEqual({
        database: 'turso',
        status: 'ok',
      })
      vi.stubEnv('BOMSCAN_ACR_LOGIN_SERVER', undefined)
      await expect(json(`${base}/api/status`)).resolves.toStrictEqual({
        github: { connected: false },
        runtime: { name: 'Node.js', version: process.versions.node },
      })
      // A refresh starts on request; without a connection it only matches what is stored.
      const started = await fetch(`${base}/api/refresh`, {
        body: '{}',
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      const running = fields(await started.json()).get('running')
      expect(running).toMatchObject({ trigger: 'api' })
      expect(running).not.toHaveProperty('repository')
      await services.refresher.settled()
      const status = fields(await json(`${base}/api/refresh`))
      expect(status.get('running')).toBeNull()
      expect(status.get('last')).not.toHaveProperty('repository')
      expect(status.get('last')).toMatchObject({
        collected: [],
        matched: [],
        problem: 'GitHub is not connected.',
        trigger: 'api',
      })
    } finally {
      vi.unstubAllEnvs()
      await close(server)
    }
  },
  firstScannerDownload,
)

it('advertises only a self-hosted ACR login hostname in the runtime status', async () => {
  const { base, server } = await listen({ root: directory, services, vite: null })
  try {
    const url = `${base}/api/status`
    vi.stubEnv('BOMSCAN_ACR_LOGIN_SERVER', 'Contoso-abc123.azurecr.io')
    await expect(json(url)).resolves.toMatchObject({
      runtime: { acrLoginServer: 'contoso-abc123.azurecr.io' },
    })
    vi.stubEnv('BOMSCAN_ACR_LOGIN_SERVER', 'user:password@contoso.azurecr.io')
    await expect(json(url)).resolves.not.toHaveProperty('runtime.acrLoginServer')
    vi.stubEnv('BOMSCAN_ACR_LOGIN_SERVER', 'contoso.azurecr.io')
    await expect(json(url)).resolves.toHaveProperty('runtime.acrLoginServer', 'contoso.azurecr.io')
  } finally {
    vi.unstubAllEnvs()
    await close(server)
  }
})

it('rejects invalid refresh scopes and reports a single imported target through completion', async () => {
  await importTarget(services, {
    document: { bomFormat: 'CycloneDX', components: [], specVersion: '1.6' },
    match: false,
    service: 'web',
    target: 'demo',
  })
  const gate = new AbortController()
  const refresher = new Refresher({
    database,
    settings: services.settings,
    scanner: async () => {
      await once(gate.signal, 'abort')
      throw new Error('Offline')
    },
  })
  const { base, server } = await listen({
    root: directory,
    services: { ...services, refresher },
    vite: null,
  })
  const start = async (body: unknown) =>
    await fetch(`${base}/api/refresh`, {
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', Origin: base },
      method: 'POST',
    })
  try {
    const rejected = await Promise.all([
      start(null),
      start([]),
      start({ repositories: [] }),
      start({ repository: null }),
      start({ repository: '' }),
      start({ repository: 'unselected/repo' }),
      start({ repository: 'import:unknown' }),
    ])
    expect(rejected.map((response) => response.status)).toStrictEqual([
      400, 400, 400, 400, 400, 404, 404,
    ])
    expect(refresher.status()).toStrictEqual({
      last: null,
      recent: [],
      running: null,
      scanner: { version: OSV_SCANNER.version },
    })

    const pick = { repository: 'import:demo' }
    await expect((await start(pick)).json()).resolves.toMatchObject({ running: pick })
    expect((await start({})).status).toBe(409)
    gate.abort()
    await refresher.settled()
    await expect(json(`${base}/api/refresh`)).resolves.toMatchObject({
      last: { ...pick, collected: [], matched: [pick], problem: null },
      recent: [
        { ...pick, step: 'Matching the stored SBOM against OSV' },
        { step: 'Preparing OSV-Scanner' },
      ],
      running: null,
    })
  } finally {
    gate.abort()
    await refresher.close()
    await close(server)
    await deleteImportedTarget(database, 'demo')
  }
})

it('resets one target to an unknown status without losing its inventory', async () => {
  await importTarget(services, {
    document: { bomFormat: 'CycloneDX', components: [], specVersion: '1.6' },
    match: false,
    service: 'web',
    target: 'demo',
  })
  const key = 'import:demo'
  await database.run(
    `INSERT INTO findings (repository, origin, advisory, ecosystem, name, version, ids, cves,
       severity, summary, fixed) VALUES (?, 'osv', 'GHSA-1', 'npm', 'demo', '1.0.0', '["GHSA-1"]',
       '[]', 'high', 'Demo', '[]')`,
    key,
  )
  await database.run("INSERT INTO matches VALUES (?, 1, 1, '2.8.1', NULL, NULL)", key)
  const gate = new AbortController()
  const refresher = new Refresher({
    database,
    settings: services.settings,
    scanner: async () => {
      await once(gate.signal, 'abort')
      throw new Error('Offline')
    },
  })
  const { base, server } = await listen({
    root: directory,
    services: { ...services, refresher },
    vite: null,
  })
  const reset = async (body: unknown) => {
    const response = await fetch(`${base}/api/findings`, {
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', Origin: base },
      method: 'DELETE',
    })
    return response.status
  }
  try {
    await expect(reset({})).resolves.toBe(400)
    await expect(reset({ repository: 'unselected/repo' })).resolves.toBe(404)
    refresher.start('api', 'import:other')
    await expect(reset({ repository: key })).resolves.toBe(409)
    gate.abort()
    await refresher.settled()
    await expect(json(`${base}/api/findings`)).resolves.toMatchObject({
      findings: [{ repository: key }],
      repositories: [{ matchedAt: 1, repository: key }],
    })

    await expect(reset({ repository: key })).resolves.toBe(200)
    await expect(json(`${base}/api/findings`)).resolves.toMatchObject({
      findings: [],
      repositories: [{ images: [{ service: 'web' }], matchedAt: null, repository: key }],
    })
  } finally {
    gate.abort()
    await refresher.close()
    await close(server)
    await deleteImportedTarget(database, 'demo')
  }
})

it('answers only loopback hosts and same-origin JSON changes, and confines static reads', async () => {
  const { base, server } = await listen({ root: directory, services, vite: null })
  try {
    const foreign = ['example.test', 'user@localhost'].flatMap((host) =>
      ['/', '/api/status'].map(async (path) => await statusFor(base, path, host)),
    )
    await expect(Promise.all(foreign)).resolves.toStrictEqual([403, 403, 403, 403])
    await expect(statusFor(base, '/', 'localhost:3000')).resolves.toBe(200)
    await expect(
      statuses(base, [
        '/assets/%2e%2e%2f%2e%2e%2fprivate.txt',
        '/assets/escape.txt',
        '/assets/missing.js',
        '/server/index.ts',
        '/api/unknown',
        '/assets/%E0%A4%A',
      ]),
    ).resolves.toStrictEqual([404, 404, 404, 404, 404, 400])
    const changes = [
      { 'Content-Type': 'application/json', Origin: 'https://example.test' },
      { 'Content-Type': 'text/plain', Origin: base },
      { 'Content-Type': 'application/json', Origin: base },
    ].map(
      async (headers) => await fetch(`${base}/api/status`, { body: '{}', headers, method: 'POST' }),
    )
    const [foreignOrigin, plainText, sameOrigin] = await Promise.all(changes)
    expect(foreignOrigin?.status).toBe(403)
    expect(plainText?.status).toBe(403)
    expect(sameOrigin?.status).toBe(405)
    expect(sameOrigin?.headers.get('allow')).toBe('GET, HEAD')
    const page = await fetch(`${base}/`, { method: 'DELETE' })
    expect(page.status).toBe(405)
  } finally {
    await close(server)
  }
}, 60_000)

it('asks for a build when the client was not built', async () => {
  const root = join(directory, 'unbuilt')
  const { base, server } = await listen({ root, services, vite: null })
  try {
    const page = await fetch(`${base}/`)
    expect(page.status).toBe(503)
    await expect(page.text()).resolves.toBe('Build the web application with bun run build.')
  } finally {
    await close(server)
  }
}, 60_000)

it('serves the client through Vite middleware in development', async () => {
  const vite = await createViteServer({
    appType: 'custom',
    logLevel: 'silent',
    root: repository,
    server: { hmr: false, middlewareMode: true },
  })
  const { base, server } = await listen({ root: repository, services, vite })
  try {
    const page = await (await fetch(`${base}/`)).text()
    expect(page).toContain('/@vite/client')
    expect(page).toContain('/src/main.ts')
    const entry = await fetch(`${base}/src/main.ts`)
    expect(entry.headers.get('content-type')).toContain('javascript')
    await expect(entry.text()).resolves.toContain('createApp')
    await expect(json(`${base}/api/status`)).resolves.toMatchObject({
      github: { connected: false },
    })
  } finally {
    await close(server)
    await vite.close()
  }
}, 60_000)

/** A settings change sent like the page sends it, with `headers` replacing any of its own. */
async function put(
  base: string,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): Promise<Response> {
  return await fetch(`${base}/api/settings`, {
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', Origin: base, ...headers },
    method: 'PUT',
  })
}

/** The status of a settings change with a Host header that fetch would not send. */
async function putFor(base: string, host: string): Promise<number> {
  const outgoing = httpRequest(`${base}/api/settings`, {
    headers: { 'Content-Type': 'application/json', host },
    method: 'PUT',
  })
  outgoing.end('{}')
  const events: readonly unknown[] = await once(outgoing, 'response')
  const [response] = events
  if (!(response instanceof IncomingMessage)) {
    throw new TypeError('Invalid HTTP response')
  }
  response.resume()
  await once(response, 'end')
  return response.statusCode ?? 0
}

it('saves settings only from this page and never answers a saved secret', async () => {
  const replayed = await servicesWith('token.json')
  const { base, server } = await listen({ root: directory, services: replayed, vite: null })
  const connection = {
    appId: '',
    auth: 'token',
    callbackUrl: '',
    clientId: '',
    personalAccessToken: token,
    revision: 0,
    section: 'github',
  }
  try {
    await expect(putFor(base, 'example.test')).resolves.toBe(403)
    const refused = await Promise.all([
      put(base, connection, { Origin: 'https://example.test' }),
      put(base, connection, { 'Content-Type': 'text/plain' }),
    ])
    expect(refused.map((response) => response.status)).toStrictEqual([403, 403])
    await expect(json(`${base}/api/settings`)).resolves.toMatchObject({ revision: 0 })

    const saved = await put(base, connection)
    expect(saved.status).toBe(200)
    const answers = [
      await saved.text(),
      JSON.stringify(await json(`${base}/api/settings`)),
      JSON.stringify(await json(`${base}/api/github/repositories`)),
    ]
    expect(answers.some((answer) => answer.includes(token))).toBe(false)
    expect(parse(answers[0] ?? '')).toMatchObject({
      github: { auth: 'token', hasPersonalAccessToken: true },
      revision: 1,
    })
    expect(parse(answers[2] ?? '')).toMatchObject({
      auth: 'token',
      owners: [{ login: 'itpropro' }, { login: 'Visorian' }],
    })
    const status = await json(`${base}/api/status`)
    expect(status).toMatchObject({ github: { connected: true, tokenConfigured: true } })
    expect(JSON.stringify(status)).not.toContain(token)
    const stale = await put(base, connection)
    expect(stale.status).toBe(409)
  } finally {
    await close(server)
    await database.run('DELETE FROM application_settings')
  }
}, 60_000)

it('signs in for public reads without exposing GitHub credentials or changing the saved connection', async () => {
  const verificationUri = 'https://github.com/login/device'
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(
      Response.json({
        device_code: 'secret-code',
        expires_in: 900,
        interval: 5,
        user_code: 'WXYZ-ABCD',
        verification_uri: verificationUri,
      }),
    )
    .mockResolvedValueOnce(Response.json({ access_token: token, scope: '', token_type: 'bearer' }))
    .mockResolvedValueOnce(Response.json({ login: 'octocat' }))
  const device = new GitHubDevice(undefined, request)
  const { base, server } = await listen({
    root: directory,
    services: { ...services, device },
    vite: null,
  })
  const url = `${base}/api/github/device`
  const post = async (body: unknown, origin = base): Promise<Response> =>
    await fetch(url, {
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', Origin: origin },
      method: 'POST',
    })
  const signedOut = { configured: false, login: null }
  const start = { action: 'start', clientId: 'oauth-client' }
  vi.useFakeTimers({ toFake: ['Date'] })
  try {
    await expect(json(url)).resolves.toStrictEqual(signedOut)
    expect((await post(start, 'https://example.test')).status).toBe(403)
    const challenge = await post(start)
    expect(challenge.headers.get('cache-control')).toBe('no-store')
    await expect(challenge.json()).resolves.toStrictEqual({
      expiresAt: Date.now() + 900_000,
      interval: 5,
      userCode: 'WXYZ-ABCD',
      verificationUri,
    })
    vi.setSystemTime(Date.now() + 5_000)
    await expect((await post({ action: 'poll' })).json()).resolves.toStrictEqual({
      interval: 5,
      login: 'octocat',
    })
    await expect(json(url)).resolves.toStrictEqual({ configured: false, login: 'octocat' })
    await expect(json(`${base}/api/status`)).resolves.toMatchObject({
      github: { connected: false, login: 'octocat' },
    })
    expect(device.token()).toBe(token)
    await expect((await post({ action: 'logout' })).json()).resolves.toStrictEqual(signedOut)
    expect(device.token()).toBeUndefined()
  } finally {
    vi.useRealTimers()
    await close(server)
  }
})

it('starts a browser authorization bound to this browser and refuses a callback from another', async () => {
  const replayed = await servicesWith('app.json')
  const { base, server } = await listen({ root: directory, services: replayed, vite: null })
  try {
    const saved = await put(base, {
      appId: '100001',
      auth: 'app',
      callbackUrl: `${base.replace('127.0.0.1', 'localhost')}/api/github/callback`,
      clientId: 'Iv23li00000000000000',
      clientSecret: 'replayed-client-secret',
      privateKey: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({
        format: 'pem',
        type: 'pkcs8',
      }),
      revision: 0,
      section: 'github',
    })
    expect(saved.status).toBe(200)
    const started = await fetch(`${base}/api/github/connect`, {
      body: '{}',
      headers: { 'Content-Type': 'application/json', Origin: base },
      method: 'POST',
    })
    const authorize = new URL(string(fields(await started.json()).get('url')))
    expect(authorize.origin + authorize.pathname).toBe('https://github.com/login/oauth/authorize')
    expect(authorize.searchParams.get('client_id')).toBe('Iv23li00000000000000')
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256')
    const state = authorize.searchParams.get('state') ?? ''
    expect(started.headers.get('set-cookie')).toContain(`bomscan-github-connect=${state};`)
    expect(started.headers.get('set-cookie')).toContain('HttpOnly')

    const foreign = await fetch(`${base}/api/github/callback?state=${state}&code=replayed`, {
      redirect: 'manual',
    })
    expect(foreign.status).toBe(303)
    expect(foreign.headers.get('location')).toBe('/?github_error=authorization_failed#repositories')
    expect(foreign.headers.get('set-cookie')).toBeNull()
  } finally {
    await close(server)
    await database.run('DELETE FROM application_settings')
  }
}, 60_000)
