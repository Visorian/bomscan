import type { Recording } from '../server/github-replay.ts'
/*
 * Synthetic GitHub App metadata for recorded fixtures. Live recording uses the real App ID and
 * installation IDs to talk to GitHub, then rewrites the saved recordings so committed fixtures
 * never expose a real App's identity, owner, broad permissions or installation IDs.
 */
import { array, fields, number, string } from '../shared/json.ts'

const RECORDED_APP = {
  clientId: 'Iv23li00000000000000',
  htmlUrl: 'https://github.com/apps/bomscan-test-app',
  id: 100_001,
  name: 'bomscan-test-app',
  owner: { id: 900_001, login: 'example-app-owner', type: 'User' },
  permissions: { actions: 'read', contents: 'read', metadata: 'read' },
  slug: 'bomscan-test-app',
} as const

const RECORDED_INSTALLATIONS: Readonly<Record<string, number>> = {
  itpropro: 200_002,
  visorian: 200_001,
}

// Keep the recorded catalog and the repositories refreshed for the selection tests in sync.
export const recordedRepositories: readonly string[] = [
  'visorian/azureargus',
  'visorian/diagram-canvas',
  'visorian/envsync',
  'visorian/psmde',
  'visorian/public-workflows',
]

const NEXT_SYNTHETIC_INSTALLATION_ID = 200_003
const ACCESS_TOKENS_PATH = /^\/app\/installations\/(?<id>\d+)\/access_tokens$/u
const OK = 200
const CREATED = 201

interface AnonymizedRecordings {
  readonly recordings: Recording[]
  /** Real App and installation identifiers that were substituted and must not remain in output. */
  readonly replaced: readonly string[]
}

function installationUrl(account: ReadonlyMap<string, unknown>, id: number): string {
  const login = string(account.get('login'))
  const type = string(account.get('type'))
  return type === 'Organization'
    ? `https://github.com/organizations/${encodeURIComponent(login)}/settings/installations/${id}`
    : `https://github.com/settings/installations/${id}`
}

function mapObject(
  data: ReadonlyMap<string, unknown>,
  transform: (key: string, value: unknown) => unknown,
): unknown {
  return Object.fromEntries(
    [...data.entries()].map(([key, value]) => [key, transform(key, value)] as const),
  )
}

function rewriteApp(body: unknown, replaced: Set<string>): unknown {
  const data = fields(body)
  for (const key of ['id', 'client_id', 'slug', 'name']) {
    const value = data.get(key)
    if (typeof value === 'string' && value !== '') {
      replaced.add(value)
    } else if (typeof value === 'number') {
      replaced.add(String(value))
    }
  }
  return mapObject(data, (key, value) => {
    if (key === 'id') {
      return RECORDED_APP.id
    }
    if (key === 'slug') {
      return RECORDED_APP.slug
    }
    if (key === 'name') {
      return RECORDED_APP.name
    }
    if (key === 'client_id') {
      return RECORDED_APP.clientId
    }
    if (key === 'html_url') {
      return RECORDED_APP.htmlUrl
    }
    if (key === 'permissions') {
      return { ...RECORDED_APP.permissions }
    }
    if (key === 'owner') {
      return { ...RECORDED_APP.owner }
    }
    return value
  })
}

function rewriteInstallations(body: unknown, idMap: ReadonlyMap<string, number>): unknown {
  return array(body).map((entry) => {
    const data = fields(entry)
    const realId = String(number(data.get('id')))
    const syntheticId = idMap.get(realId)
    if (syntheticId === undefined) {
      throw new Error(`Missing synthetic installation ID for installation ${realId}.`)
    }
    const account = fields(data.get('account'))
    return mapObject(data, (key, value) => {
      if (key === 'id') {
        return syntheticId
      }
      if (key === 'app_id') {
        return RECORDED_APP.id
      }
      if (key === 'html_url') {
        return installationUrl(account, syntheticId)
      }
      if (key === 'permissions') {
        return { ...RECORDED_APP.permissions }
      }
      return value
    })
  })
}

function collectInstallations(
  recordings: readonly Recording[],
  replaced: Set<string>,
): Map<string, number> {
  const idMap = new Map<string, number>()
  const byAccount = new Map<string, number>(Object.entries(RECORDED_INSTALLATIONS))
  let nextId = NEXT_SYNTHETIC_INSTALLATION_ID
  for (const recording of recordings) {
    const { pathname } = new URL(recording.request.url)
    if (
      recording.request.method !== 'GET' ||
      pathname !== '/app/installations' ||
      recording.response.status !== OK
    ) {
      continue
    }
    for (const entry of array(recording.response.body)) {
      const data = fields(entry)
      const realId = String(number(data.get('id')))
      const appId = data.get('app_id')
      if (typeof appId === 'number') {
        replaced.add(String(appId))
      }
      replaced.add(realId)
      const login = string(fields(data.get('account')).get('login')).toLowerCase()
      let syntheticId = byAccount.get(login)
      if (syntheticId === undefined) {
        syntheticId = nextId
        nextId += 1
        byAccount.set(login, syntheticId)
      }
      idMap.set(realId, syntheticId)
    }
  }
  return idMap
}

function rewriteTokenResponse(body: unknown): unknown {
  return mapObject(fields(body), (key, value) =>
    key === 'permissions' ? { ...RECORDED_APP.permissions } : value,
  )
}

/** Replaces real GitHub App and installation metadata in `recordings` with synthetic values. */
function anonymizeAppRecordings(recordings: readonly Recording[]): AnonymizedRecordings {
  const replaced = new Set<string>()
  const idMap = collectInstallations(recordings, replaced)
  const rewritten = recordings.map((recording): Recording => {
    const url = new URL(recording.request.url)
    if (
      recording.request.method === 'GET' &&
      url.pathname === '/app' &&
      recording.response.status === OK
    ) {
      return {
        ...recording,
        response: { ...recording.response, body: rewriteApp(recording.response.body, replaced) },
      }
    }
    if (
      recording.request.method === 'GET' &&
      url.pathname === '/app/installations' &&
      recording.response.status === OK
    ) {
      return {
        ...recording,
        response: {
          ...recording.response,
          body: rewriteInstallations(recording.response.body, idMap),
        },
      }
    }
    const tokenMatch = ACCESS_TOKENS_PATH.exec(url.pathname)
    if (recording.request.method === 'POST' && tokenMatch !== null) {
      const realId = tokenMatch.groups?.['id'] ?? ''
      const syntheticId = idMap.get(realId)
      if (syntheticId === undefined) {
        throw new Error(`Recorded token request referenced unknown installation ${realId}.`)
      }
      replaced.add(realId)
      url.pathname = `/app/installations/${syntheticId}/access_tokens`
      return {
        request: { ...recording.request, url: url.href },
        response:
          recording.response.status === CREATED
            ? { ...recording.response, body: rewriteTokenResponse(recording.response.body) }
            : recording.response,
      }
    }
    return recording
  })
  const syntheticValues = new Set<string>([
    String(RECORDED_APP.id),
    RECORDED_APP.clientId,
    RECORDED_APP.slug,
    RECORDED_APP.name,
    ...[...idMap.values()].map(String),
  ])
  return {
    recordings: rewritten,
    replaced: [...replaced].filter((value) => !syntheticValues.has(value)),
  }
}

export { anonymizeAppRecordings, RECORDED_APP, RECORDED_INSTALLATIONS }
export type { AnonymizedRecordings }
