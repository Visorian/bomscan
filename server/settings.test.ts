import { execFileSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { readdir, readFile, rm, stat } from 'node:fs/promises'
import { join } from 'node:path'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeEach, expect, it } from 'vitest'

import { parse } from '../shared/json.ts'
import { openDatabase } from './database.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import type { Recording } from './github-replay.ts'
import { GitHub } from './github.ts'
import { fileText } from './repository-files.ts'
import { selectedRepositories } from './repository-selection.ts'
import { createSettingsService } from './settings.ts'
import type { SettingsService } from './settings.ts'

const token = 'replayed-personal-access-token'
const privateKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({
  format: 'pem',
  type: 'pkcs8',
})
const fixtures = new URL('fixtures/github/', import.meta.url)
let directory = ''
let data = ''
let database: Database

async function recordings(name: string): Promise<Recording[]> {
  return parseRecordings(parse(await readFile(new URL(name, fixtures), 'utf8')))
}

async function open(request: typeof fetch): Promise<SettingsService> {
  database = await openDatabase(join(data, 'bomscan.db'))
  return await createSettingsService(database, data, request)
}

/** Closes and reopens the database and settings, as a server restart does. */
async function restart(request: typeof fetch): Promise<SettingsService> {
  await database.close()
  return await open(request)
}

/** Every byte bomscan keeps in its data directory, the database, its log and backups included. */
async function storedBytes(): Promise<string> {
  const files = await readdir(data, { recursive: true })
  const contents = await Promise.all(
    files.map(async (file) => {
      const path = join(data, file)
      return (await stat(path)).isFile() ? await readFile(path, 'latin1') : ''
    }),
  )
  return contents.join('\n')
}

const appConnection = {
  appId: '100001',
  auth: 'app',
  callbackUrl: '',
  clientId: '',
  privateKey,
  section: 'github',
}

beforeEach(() => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-settings-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  data = join(directory, '.data')
})

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

it('connects a GitHub App, keeps two owners selected across a restart and stores no secret in plain text', async () => {
  const request = replayGitHub(await recordings('app.json'), token)
  let settings = await open(request)
  expect(settings.configured()).toBe(false)
  await settings.save({ ...appConnection, revision: 0 })
  const saved = await settings.save({
    revision: 1,
    section: 'selection',
    // The single repository of a whole owner is already included and not kept twice.
    selection: {
      owners: ['itpropro'],
      repositories: ['Visorian/AzureArgus', 'itpropro/azurefetch'],
    },
  })
  expect(saved.selection).toStrictEqual({
    owners: ['itpropro'],
    repositories: ['visorian/azureargus'],
  })

  settings = await restart(request)
  expect(settings.configured()).toBe(true)
  expect(settings.read()).toStrictEqual({
    github: {
      appId: '100001',
      auth: 'app',
      callbackUrl: '',
      clientId: '',
      hasClientSecret: false,
      hasPersonalAccessToken: false,
      hasPrivateKey: true,
    },
    revision: 2,
    selection: { owners: ['itpropro'], repositories: ['visorian/azureargus'] },
  })
  await expect(
    selectedRepositories(settings.connection(), settings.selection(), request),
  ).resolves.toStrictEqual({
    repositories: [
      'itpropro/azurefetch',
      'itpropro/nuxt-oidc-auth',
      'itpropro/radius-flake',
      'visorian/azureargus',
    ],
    unavailable: [],
    unread: [],
  })

  // The first line of the key's base64 body.
  const body = privateKey.slice(privateKey.indexOf('\n') + 1, privateKey.indexOf('\n') + 65)
  expect(body.length).toBeGreaterThan(40)
  await expect(storedBytes()).resolves.not.toContain(body)
  expect(JSON.stringify(settings.read())).not.toContain(body)
  expect((await stat(join(data, 'settings.key'))).mode & 0o777).toBe(0o600)
  expect((await stat(data)).mode & 0o777).toBe(0o700)
})

it('connects with a token, keeps its selection across a restart, and refuses a repository it cannot read', async () => {
  const request = replayGitHub(await recordings('token.json'), token)
  let settings = await open(request)
  await settings.save({
    ...appConnection,
    auth: 'token',
    personalAccessToken: token,
    privateKey: undefined,
    revision: 0,
  })
  const selection = { owners: ['visorian'], repositories: ['itpropro/nuxt-oidc-auth'] }
  await settings.save({ revision: 1, section: 'selection', selection })

  await expect(
    settings.save({
      revision: 2,
      section: 'selection',
      selection: { owners: ['visorian'], repositories: ['itpropro/bomscan-no-access'] },
    }),
  ).rejects.toThrow('This GitHub connection cannot read itpropro/bomscan-no-access.')

  settings = await restart(request)
  expect(settings.read()).toMatchObject({
    github: { auth: 'token', hasPersonalAccessToken: true, hasPrivateKey: false },
    revision: 2,
    selection,
  })
  await expect(storedBytes()).resolves.not.toContain(token)
  expect(JSON.stringify(settings.read())).not.toContain(token)
})

it('removes a selected repository while GitHub refuses the saved connection', async () => {
  let settings = await open(replayGitHub(await recordings('token.json'), token))
  await settings.save({
    ...appConnection,
    auth: 'token',
    personalAccessToken: token,
    privateKey: undefined,
    revision: 0,
  })
  const repositories = ['itpropro/nuxt-oidc-auth']
  await settings.save({
    revision: 1,
    section: 'selection',
    selection: { owners: ['visorian'], repositories },
  })

  settings = await restart(async () => await Promise.resolve(new Response(null, { status: 401 })))
  await settings.save({
    revision: 2,
    section: 'selection',
    selection: { owners: ['visorian'], repositories: [] },
  })
  expect(settings.selection()).toStrictEqual({ owners: ['visorian'], repositories: [] })
  await expect(
    settings.save({
      revision: 3,
      section: 'selection',
      selection: { owners: ['visorian'], repositories },
    }),
  ).rejects.toThrow('GitHub')
})

it('keeps a blank credential, removes one only when asked, and checks a new connection against the selection', async () => {
  const request = replayGitHub(
    [...(await recordings('app.json')), ...(await recordings('token.json'))],
    token,
  )
  const settings = await open(request)
  await settings.save({ ...appConnection, personalAccessToken: token, revision: 0 })
  expect(settings.publicToken()).toBeUndefined()
  await settings.save({
    revision: 1,
    section: 'selection',
    selection: { owners: [], repositories: ['visorian/azureargus'] },
  })
  // Switching to the token keeps the selection, because the token reads it too.
  await settings.save({ ...appConnection, auth: 'token', privateKey: undefined, revision: 2 })
  expect(settings.publicToken()).toBe(token)
  expect(settings.read().github).toMatchObject({
    auth: 'token',
    hasPersonalAccessToken: true,
    hasPrivateKey: true,
  })

  await expect(
    settings.save({
      ...appConnection,
      auth: 'token',
      personalAccessToken: null,
      privateKey: undefined,
      revision: 3,
    }),
  ).rejects.toThrow('Clear the selection before removing them.')
  await settings.save({
    revision: 3,
    section: 'selection',
    selection: { owners: [], repositories: [] },
  })
  await settings.save({
    ...appConnection,
    auth: 'token',
    personalAccessToken: null,
    privateKey: undefined,
    revision: 4,
  })
  expect(settings.configured()).toBe(false)
  expect(settings.read().github).toMatchObject({
    hasPersonalAccessToken: false,
    hasPrivateKey: true,
  })
  expect(settings.publicToken()).toBeUndefined()
  await expect(settings.save({ ...appConnection, revision: 4 })).rejects.toThrow(
    'Settings changed meanwhile',
  )
})

/** The App recordings with one repository missing from an owner's installation, as before it was added. */
function withoutRepository(
  source: readonly Recording[],
  owner: string,
  fullName: string,
): Recording[] {
  return source.map((recording) => {
    const { body } = recording.response
    if (
      recording.request.identity !== `installation:${owner}` ||
      typeof body !== 'object' ||
      body === null ||
      !('repositories' in body) ||
      !Array.isArray(body.repositories)
    ) {
      return recording
    }
    const repositories = body.repositories.filter(
      (entry: unknown) =>
        typeof entry !== 'object' ||
        entry === null ||
        !('full_name' in entry) ||
        entry.full_name !== fullName,
    )
    return {
      ...recording,
      response: { ...recording.response, body: { repositories, total_count: repositories.length } },
    }
  })
}

it('takes the repositories a whole owner gains and drops the ones it loses at the next read', async () => {
  const app = await recordings('app.json')
  const before = replayGitHub(withoutRepository(app, 'itpropro', 'itpropro/radius-flake'), token)
  const after = replayGitHub(app, token)
  const settings = await open(before)
  await settings.save({ ...appConnection, revision: 0 })
  await settings.save({
    revision: 1,
    section: 'selection',
    selection: { owners: ['itpropro'], repositories: ['visorian/azureargus'] },
  })
  const connection = settings.connection()
  const selection = settings.selection()
  const earlier = await selectedRepositories(connection, selection, before)
  expect(earlier.repositories).toStrictEqual([
    'itpropro/azurefetch',
    'itpropro/nuxt-oidc-auth',
    'visorian/azureargus',
  ])
  const gained = await selectedRepositories(connection, selection, after)
  expect(gained.repositories).toContain('itpropro/radius-flake')
  const lost = await selectedRepositories(connection, selection, before)
  expect(lost.repositories).not.toContain('itpropro/radius-flake')

  // A single repository the connection lost stays selected and is reported, unlike an owner's.
  const single = await selectedRepositories(
    connection,
    { owners: [], repositories: ['itpropro/radius-flake'] },
    before,
  )
  expect(single).toStrictEqual({
    repositories: [],
    unavailable: ['itpropro/radius-flake'],
    unread: [],
  })
})

it('reads a file from a repository branch, and null for a file it does not have', async () => {
  const github = new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(await recordings('files.json'), token),
  )
  try {
    const manifest = await fileText(github, 'itpropro/nuxt-oidc-auth', 'package.json', 'main')
    expect(parse(manifest ?? '')).toMatchObject({ name: 'nuxt-oidc-auth' })
    await expect(
      fileText(github, 'itpropro/nuxt-oidc-auth', 'bomscan-missing-file.txt', 'main'),
    ).resolves.toBeNull()
  } finally {
    github.close()
  }
  database = await openDatabase(join(data, 'bomscan.db'))
})

it('saves public GitHub URLs without credentials and rejects inaccessible or invalid additions', async () => {
  const calls: string[] = []
  const request: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    expect(new Headers(init?.headers).has('authorization')).toBe(false)
    calls.push(url)
    return await Promise.resolve(
      url === 'https://api.github.com/repos/example/demo'
        ? Response.json({ full_name: 'Example/Demo', private: false })
        : new Response(null, { status: 404 }),
    )
  }
  let settings = await open(request)
  const save = async (name: string) =>
    await settings.save({
      revision: settings.read().revision,
      section: 'selection',
      selection: { owners: [], publicRepositories: [name], repositories: [] },
    })
  await save('https://github.com/Example/Demo.git')
  settings = await restart(request)
  expect(settings.configured()).toBe(false)
  expect(settings.selection()).toMatchObject({ publicRepositories: ['example/demo'] })
  await expect(save('https://github.com.evil.example/example/demo')).rejects.toThrow('owner/name')
  await expect(save('other/..')).rejects.toThrow('owner/name')
  await expect(save('other/hidden')).rejects.toThrow('other/hidden')
  expect(settings.selection()).toMatchObject({ publicRepositories: ['example/demo'] })
  expect(calls).toStrictEqual([
    'https://api.github.com/repos/example/demo',
    'https://api.github.com/repos/other/hidden',
  ])
})
