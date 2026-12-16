/* Parses a settings change from the page into a typed update, refusing anything out of bounds. */
import { createPrivateKey } from 'node:crypto'

import { array, fields, string } from '../shared/json.ts'
import { parseSelection } from '../shared/settings-model.ts'
import type { GitHubAuth, RepositorySelection } from '../shared/settings-model.ts'
import { SettingsError } from './settings-error.ts'

const CONFLICT = 409
const limits = { names: 500, secret: 16_384, text: 500 }
const controlCharacters = /\p{Cc}/u
const numericId = /^[1-9]\d*$/u

/** A saved secret: unchanged when undefined, removed when null, replaced by a string. */
type SecretChange = string | null | undefined

interface GitHubUpdate {
  readonly section: 'github'
  readonly auth: GitHubAuth
  readonly appId: string
  readonly clientId: string
  readonly callbackUrl: string
  readonly privateKey: SecretChange
  readonly clientSecret: SecretChange
  readonly personalAccessToken: SecretChange
}

interface SelectionUpdate {
  readonly section: 'selection'
  readonly selection: RepositorySelection
}

type SettingsUpdate = GitHubUpdate | SelectionUpdate

function text(value: unknown, label: string): string {
  const result = string(value).trim()
  if (result.length > limits.text || controlCharacters.test(result)) {
    throw new SettingsError(`${label} contains invalid characters or is too long.`)
  }
  return result
}

function secret(value: unknown, label: string): SecretChange {
  if (value === undefined || value === null) {
    return value
  }
  const result = string(value).trim()
  if (result === '') {
    throw new SettingsError(`Enter the ${label}, leave it unchanged, or remove it.`)
  }
  if (result.length > limits.secret || controlCharacters.test(result)) {
    throw new SettingsError(`The ${label} contains invalid characters or is too long.`)
  }
  return result
}

/** An unencrypted RSA key in PEM, stored in one normalized form. */
function privateKey(value: unknown): SecretChange {
  if (value === undefined || value === null) {
    return value
  }
  const pem = string(value).trim()
  try {
    if (pem.length > limits.secret || !pem.startsWith('-----BEGIN ')) {
      throw new Error('Not a PEM key.')
    }
    const key = createPrivateKey(pem)
    if (key.asymmetricKeyType !== 'rsa') {
      throw new Error('Unsupported key type.')
    }
    return key.export({ format: 'pem', type: 'pkcs8' })
  } catch {
    throw new SettingsError('Provide the GitHub App private key as an unencrypted PEM file.')
  }
}

function appId(value: unknown): string {
  const id = text(value, 'The App ID')
  if (id !== '' && !numericId.test(id)) {
    throw new SettingsError('The GitHub App ID is a positive number.')
  }
  return id
}

/** An HTTPS callback, or HTTP on this machine, that ends in the callback path. */
function callbackUrl(value: unknown): string {
  const address = text(value, 'The callback URL')
  if (address === '') {
    return address
  }
  const url = URL.parse(address)
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url?.hostname ?? '')
  if (
    url === null ||
    (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/api/github/callback'
  ) {
    throw new SettingsError(
      'Use an HTTPS callback URL ending in /api/github/callback, or HTTP on localhost.',
    )
  }
  return url.href
}

/** Whole owners, and single repositories outside them, within the size limit. */
function selection(value: unknown): RepositorySelection {
  const data = fields(value)
  if (
    array(data.get('owners')).length +
      array(data.get('repositories')).length +
      array(data.get('publicRepositories') ?? []).length >
    limits.names
  ) {
    throw new SettingsError(`Select at most ${limits.names} owners and repositories.`)
  }
  let parsed: RepositorySelection
  try {
    parsed = parseSelection(value)
  } catch {
    throw new SettingsError(
      'Use owner/name or the HTTPS GitHub repository URL for each public repository.',
    )
  }
  // A repository of a whole owner is already included.
  const owners = new Set(parsed.owners)
  return {
    ...parsed,
    repositories: parsed.repositories.filter(
      (name) => !owners.has(name.slice(0, name.indexOf('/'))),
    ),
  }
}

function githubUpdate(data: ReadonlyMap<string, unknown>): GitHubUpdate {
  const auth = data.get('auth')
  if (auth !== 'app' && auth !== 'token') {
    throw new SettingsError('Choose a GitHub App or a personal access token.')
  }
  return {
    appId: appId(data.get('appId')),
    auth,
    callbackUrl: callbackUrl(data.get('callbackUrl')),
    clientId: text(data.get('clientId'), 'The client ID'),
    clientSecret: secret(data.get('clientSecret'), 'client secret'),
    personalAccessToken: secret(data.get('personalAccessToken'), 'personal access token'),
    privateKey: privateKey(data.get('privateKey')),
    section: 'github',
  }
}

/** The change a request asks for, if it was made against the current `revision`. */
function parseUpdate(value: unknown, revision: number): SettingsUpdate {
  let data: ReadonlyMap<string, unknown>
  try {
    data = fields(value)
  } catch {
    throw new SettingsError('Expected a settings object.')
  }
  if (data.get('revision') !== revision) {
    throw new SettingsError(
      'Settings changed meanwhile. Reload them before saving again.',
      CONFLICT,
    )
  }
  try {
    if (data.get('section') === 'github') {
      return githubUpdate(data)
    }
    if (data.get('section') === 'selection') {
      return { section: 'selection', selection: selection(data.get('selection')) }
    }
  } catch (error) {
    throw error instanceof SettingsError ? error : new SettingsError('Invalid settings request.')
  }
  throw new SettingsError('Save either the GitHub connection or the repository selection.')
}

export { parseUpdate }
export type { GitHubUpdate, SecretChange, SelectionUpdate, SettingsUpdate }
