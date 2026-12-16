/*
 * Records the GitHub responses the tests replay, from the real API through the app's own code.
 *
 *   bun scripts/record-github.ts <credentials directory> <App ID>
 *
 * The directory holds `app-private-key.pem` and `token`. Every response is scrubbed before the app
 * sees it: only public repositories of the kept owners remain, objects keep the fields bomscan
 * reads, and minted installation tokens are replaced. The run fails if a credential survives.
 */
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { discoverRepositories } from '../server/github-catalog.ts'
import type { GitHubConnection } from '../server/github-connect-data.ts'
import { installationToken } from '../server/github-replay.ts'
import type { Identity, Recording } from '../server/github-replay.ts'
import { GitHub } from '../server/github.ts'
import { fileText } from '../server/repository-files.ts'
import { fields, string } from '../shared/json.ts'
import { anonymizeAppRecordings, RECORDED_APP, recordedRepositories } from './recorded-app.ts'

const keptOwners = new Set(['itpropro', 'visorian'])
const fixtures = fileURLToPath(new URL('../server/fixtures/github/', import.meta.url))
const jwtShape = /^[\w-]+\.[\w-]+\.[\w-]+$/u
const bearer = /^Bearer /u
const [credentials, appId] = process.argv.slice(2)
if (credentials === undefined || appId === undefined) {
  process.stderr.write('Usage: bun scripts/record-github.ts <credentials directory> <App ID>\n')
  process.exit(1)
}
const privateKey = await readFile(join(credentials, 'app-private-key.pem'), 'utf8')
const token = (await readFile(join(credentials, 'token'), 'utf8')).trim()
// Installation tokens GitHub minted during the run, by the placeholder the app sees instead.
const minted = new Map<string, string>()
// Installation IDs by ID, with their account, from the installation list.
const installations = new Map<string, string>()

/** The named fields of a JSON object, with `extra` fields set after them. */
function pick(
  value: unknown,
  names: readonly string[],
  extra: readonly (readonly [string, unknown])[] = [],
): unknown {
  const data = fields(value)
  const result: unknown = Object.fromEntries([
    ...names.filter((name) => data.has(name)).map((name) => [name, data.get(name)] as const),
    ...extra,
  ])
  return result
}

function owner(value: unknown): string {
  return string(fields(fields(value).get('owner') ?? fields(value).get('account')).get('login'))
}

/** Public repositories of the kept owners, with the fields bomscan reads. */
function repositories(values: unknown): unknown[] {
  return (Array.isArray(values) ? values : [])
    .filter((value) => {
      const data = fields(value)
      const login = owner(value).toLowerCase()
      return (
        data.get('private') === false &&
        keptOwners.has(login) &&
        (login !== 'visorian' ||
          recordedRepositories.includes(string(data.get('full_name')).toLowerCase()))
      )
    })
    .map((value) =>
      pick(
        value,
        ['id', 'name', 'full_name', 'private', 'html_url', 'default_branch', 'archived'],
        [['owner', pick(fields(value).get('owner'), ['login', 'id', 'type'])]],
      ),
    )
}

function scrub(path: string, method: string, body: unknown): unknown {
  if (method === 'POST' && path.endsWith('/access_tokens')) {
    const data = fields(body)
    const account = installations.get(path.split('/')[3] ?? '') ?? 'unknown'
    minted.set(installationToken(account), string(data.get('token')))
    return pick(
      body,
      ['expires_at', 'permissions', 'repository_selection'],
      [['token', installationToken(account)]],
    )
  }
  if (path === '/app') {
    return pick(
      body,
      ['id', 'slug', 'name', 'client_id', 'html_url', 'permissions'],
      [['owner', pick(fields(body).get('owner'), ['login', 'id', 'type'])]],
    )
  }
  if (path === '/app/installations') {
    const kept = (Array.isArray(body) ? body : []).filter((entry) =>
      keptOwners.has(owner(entry).toLowerCase()),
    )
    for (const entry of kept) {
      installations.set(String(fields(entry).get('id')), owner(entry).toLowerCase())
    }
    return kept.map((entry) =>
      pick(
        entry,
        ['id', 'app_id', 'html_url', 'suspended_at', 'repository_selection', 'permissions'],
        [['account', pick(fields(entry).get('account'), ['login', 'id', 'type'])]],
      ),
    )
  }
  if (path === '/installation/repositories') {
    const listed = repositories(fields(body).get('repositories'))
    return { repositories: listed, total_count: listed.length }
  }
  if (path === '/user/repos') {
    return repositories(body)
  }
  if (path.includes('/contents/')) {
    return pick(body, [
      'name',
      'path',
      'sha',
      'size',
      'type',
      'encoding',
      'content',
      'message',
      'status',
    ])
  }
  return pick(body, ['message', 'status'])
}

function identityOf(authorization: string): Identity {
  const credential = authorization.replace(bearer, '')
  if (credential === token) {
    return 'token'
  }
  if (minted.has(credential)) {
    return `installation:${credential.slice(installationToken('').length)}`
  }
  if (jwtShape.test(credential)) {
    return 'app'
  }
  throw new Error('A request used a credential the recorder does not know.')
}

/** Records each exchange, and hands the app the scrubbed response it records. */
function recorder(recordings: Recording[]): typeof fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    const method = init?.method ?? 'GET'
    const headers = new Headers(init?.headers)
    const authorization = headers.get('authorization') ?? ''
    const identity = identityOf(authorization)
    // The app holds a placeholder for each installation token; GitHub gets the real one.
    const real = minted.get(authorization.replace(bearer, ''))
    if (real !== undefined) {
      headers.set('Authorization', `Bearer ${real}`)
    }
    const response = await fetch(url, { ...init, headers })
    const body = scrub(url.pathname, method, await response.json())
    const link = response.headers.get('link')
    recordings.push({
      request: {
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
        identity,
        method,
        url: url.href,
      },
      response: { body, link, location: null, status: response.status },
    })
    return Response.json(body, {
      headers: { 'Content-Type': 'application/json', ...(link === null ? {} : { Link: link }) },
      status: response.status,
    })
  }
}

async function save(
  name: string,
  recordings: readonly Recording[],
  extraForbidden: readonly string[] = [],
): Promise<void> {
  const text = `${JSON.stringify(recordings, null, 2)}\n`
  const secrets = [token, ...minted.values(), privateKey.trim(), 'PRIVATE KEY', ...extraForbidden]
  if (secrets.some((secret) => text.includes(secret))) {
    throw new Error(`${name} would contain a credential or real App metadata; nothing was written.`)
  }
  await writeFile(join(fixtures, name), text)
  process.stdout.write(`${name}: ${recordings.length} exchanges\n`)
}

const connection: GitHubConnection = {
  appId,
  auth: 'app',
  callbackUrl: '',
  clientId: '',
  clientSecret: null,
  personalAccessToken: token,
  privateKey,
}

const app: Recording[] = []
await discoverRepositories(connection, recorder(app))
const anonymizedApp = anonymizeAppRecordings(app)
await save('app.json', anonymizedApp.recordings, [
  ...anonymizedApp.replaced,
  ...(appId === String(RECORDED_APP.id) ? [] : [appId]),
])

const user: Recording[] = []
await discoverRepositories({ ...connection, auth: 'token' }, recorder(user))
await save('token.json', user)

const files: Recording[] = []
const github = new GitHub({ auth: 'token', personalAccessToken: token }, recorder(files))
await fileText(github, 'itpropro/nuxt-oidc-auth', 'package.json', 'main')
await fileText(github, 'itpropro/nuxt-oidc-auth', 'bomscan-missing-file.txt', 'main')
github.close()
await save('files.json', files)
