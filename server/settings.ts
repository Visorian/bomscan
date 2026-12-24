/*
 * The saved settings: one database row with the plain settings and the encrypted credentials.
 * A save that changes what GitHub access bomscan has first proves that access with GitHub.
 */
import type { Database } from '@tursodatabase/database'

import { fields, number, parse, string } from '../shared/json.ts'
import { parseSelection } from '../shared/settings-model.ts'
import type { GitHubAuth, RepositorySelection, Settings } from '../shared/settings-model.ts'
import { GitHubAccessError } from './github-access-error.ts'
import { discoverRepositories } from './github-catalog.ts'
import type { GitHubConnection } from './github-connect-data.ts'
import { GitHubError } from './github-error.ts'
import { GitHub } from './github.ts'
import type { PublicToken } from './github.ts'
import { resolveSelection } from './repository-selection.ts'
import { SettingsError } from './settings-error.ts'
import { decryptSecrets, encryptionKey, encryptSecrets } from './settings-secrets.ts'
import type { SettingsSecrets } from './settings-secrets.ts'
import { parseUpdate } from './settings-update.ts'
import type { GitHubUpdate, SecretChange, SettingsUpdate } from './settings-update.ts'

const UNAUTHORIZED = 401
const NOT_FOUND = 404
const CONFLICT = 409
const BAD_GATEWAY = 502

/** What the row's plain column holds: the settings without the saved-secret flags. */
interface StoredSettings {
  readonly revision: number
  readonly github: {
    readonly auth: GitHubAuth
    readonly appId: string
    readonly clientId: string
    readonly callbackUrl: string
  }
  readonly selection: RepositorySelection
}

interface SettingsState {
  readonly settings: StoredSettings
  readonly secrets: SettingsSecrets
}

function parseStored(value: unknown): StoredSettings {
  const data = fields(value)
  const github = fields(data.get('github'))
  const auth = github.get('auth')
  if (auth !== 'app' && auth !== 'token') {
    throw new TypeError('Invalid stored GitHub authentication method.')
  }
  return {
    github: {
      appId: string(github.get('appId')),
      auth,
      callbackUrl: string(github.get('callbackUrl')),
      clientId: string(github.get('clientId')),
    },
    revision: number(data.get('revision')),
    selection: parseSelection(data.get('selection')),
  }
}

function connectionOf(state: SettingsState): GitHubConnection {
  return { ...state.settings.github, ...state.secrets }
}

/** Whether the chosen method has the credentials it needs. */
function isConfigured(state: SettingsState): boolean {
  const { auth, appId } = state.settings.github
  return auth === 'token'
    ? state.secrets.personalAccessToken !== null
    : appId !== '' && state.secrets.privateKey !== null
}

function changed(change: SecretChange, saved: string | null): string | null {
  return change === undefined ? saved : change
}

function githubState(state: SettingsState, update: GitHubUpdate): SettingsState {
  return {
    secrets: {
      clientSecret: changed(update.clientSecret, state.secrets.clientSecret),
      personalAccessToken: changed(update.personalAccessToken, state.secrets.personalAccessToken),
      privateKey: changed(update.privateKey, state.secrets.privateKey),
    },
    settings: {
      ...state.settings,
      github: {
        appId: update.appId,
        auth: update.auth,
        callbackUrl: update.callbackUrl,
        clientId: update.clientId,
      },
      revision: state.settings.revision + 1,
    },
  }
}

function nextState(state: SettingsState, update: SettingsUpdate): SettingsState {
  return update.section === 'github'
    ? githubState(state, update)
    : {
        secrets: state.secrets,
        settings: {
          ...state.settings,
          revision: state.settings.revision + 1,
          selection: update.selection,
        },
      }
}

/** A failed GitHub read as the message the page shows; it never contains a credential. */
function accessError(error: unknown): SettingsError {
  if (error instanceof SettingsError) {
    return error
  }
  if (error instanceof GitHubError && error.status === UNAUTHORIZED) {
    return new SettingsError('GitHub did not accept these credentials.')
  }
  const reason = error instanceof GitHubError || error instanceof GitHubAccessError
  return new SettingsError(
    reason
      ? `GitHub refused the check: ${error.message}`
      : 'GitHub could not be reached to check access. Try again.',
    BAD_GATEWAY,
  )
}

/** Check only additions so a repository going private cannot prevent its removal. */
async function verifyPublic(
  names: readonly string[],
  request: typeof fetch,
  publicToken: PublicToken | undefined,
): Promise<void> {
  if (names.length === 0) {
    return
  }
  const github = new GitHub({ auth: 'public', publicToken }, request)
  try {
    await Promise.all(
      names.map(async (name) => {
        try {
          await github.get(`/repos/${name}`)
        } catch (error) {
          if (!(error instanceof GitHubError && error.status === NOT_FOUND)) {
            throw accessError(error)
          }
          throw new SettingsError(
            `GitHub has no public repository at ${name}. Check the name or connect GitHub for private access.`,
          )
        }
      }),
    )
  } finally {
    github.close()
  }
}

/** Refuses a state whose connection can't read every selected owner and repository. */
async function verifyAccess(
  state: SettingsState,
  section: SettingsUpdate['section'],
  request: typeof fetch,
): Promise<void> {
  const { selection } = state.settings
  const empty = selection.owners.length === 0 && selection.repositories.length === 0
  if (section === 'selection' && empty) {
    return
  }
  if (!isConfigured(state)) {
    if (!empty) {
      throw new SettingsError(
        section === 'selection'
          ? 'Save a working GitHub connection before selecting repositories.'
          : 'The selected repositories need these credentials. Clear the selection before removing them.',
      )
    }
    return
  }
  let unavailable: readonly string[]
  try {
    ;({ unavailable } = resolveSelection(
      await discoverRepositories(connectionOf(state), request),
      selection,
    ))
  } catch (error) {
    throw accessError(error)
  }
  if (unavailable.length > 0) {
    throw new SettingsError(`This GitHub connection cannot read ${unavailable.join(', ')}.`)
  }
}

export class SettingsService {
  readonly #database: Database
  readonly #key: Buffer
  readonly #request: typeof fetch
  readonly #sessionToken: PublicToken | undefined
  #state: SettingsState
  #saving = false

  public constructor(
    database: Database,
    key: Buffer,
    state: SettingsState,
    request: typeof fetch,
    sessionToken?: PublicToken,
  ) {
    this.#database = database
    this.#key = key
    this.#state = state
    this.#request = request
    this.#sessionToken = sessionToken
  }

  /** Only public API reads use this credential. Checkouts stay anonymous and skip Actions. */
  public readonly publicToken: PublicToken = (rejected) => {
    const session = this.#sessionToken?.(rejected)
    if (session !== undefined) {
      return session
    }
    const { settings, secrets } = this.#state
    return settings.github.auth === 'token' ? (secrets.personalAccessToken ?? undefined) : undefined
  }

  /** The settings the page sees: no secret, only whether each one is saved. */
  public read(): Settings {
    const { settings, secrets } = this.#state
    return {
      github: {
        ...settings.github,
        hasClientSecret: secrets.clientSecret !== null,
        hasPersonalAccessToken: secrets.personalAccessToken !== null,
        hasPrivateKey: secrets.privateKey !== null,
      },
      revision: settings.revision,
      selection: settings.selection,
    }
  }

  public configured(): boolean {
    return isConfigured(this.#state)
  }

  /** The connection with its secrets, for the server's own GitHub requests. */
  public connection(): GitHubConnection {
    return connectionOf(this.#state)
  }

  public selection(): RepositorySelection {
    return this.#state.settings.selection
  }

  /** Validates, verifies and saves a change, answering the settings after it. */
  public async save(value: unknown): Promise<Settings> {
    if (this.#saving) {
      throw new SettingsError('Another settings change is being saved. Try again.', CONFLICT)
    }
    const update = parseUpdate(value, this.#state.settings.revision)
    const next = nextState(this.#state, update)
    this.#saving = true
    try {
      if (update.section === 'selection') {
        const saved = new Set(this.selection().publicRepositories)
        await verifyPublic(
          (update.selection.publicRepositories ?? []).filter((name) => !saved.has(name)),
          this.#request,
          this.publicToken,
        )
      }
      // Removing entries needs no access, so an expired connection can't keep them selected.
      const { owners, repositories } = this.selection()
      if (
        update.section === 'github' ||
        update.selection.owners.some((name) => !owners.includes(name)) ||
        update.selection.repositories.some((name) => !repositories.includes(name))
      ) {
        await verifyAccess(next, update.section, this.#request)
      }
      await this.#database.run(
        'INSERT OR REPLACE INTO application_settings VALUES (1, ?, ?)',
        JSON.stringify(next.settings),
        encryptSecrets(next.secrets, this.#key),
      )
      this.#state = next
      return this.read()
    } finally {
      this.#saving = false
    }
  }
}

/** Loads the saved settings, with the key in `directory` that decrypts their credentials. */
export async function createSettingsService(
  database: Database,
  directory: string,
  request: typeof fetch = fetch,
  sessionToken?: PublicToken,
): Promise<SettingsService> {
  const key = await encryptionKey(directory)
  const row: unknown = await database.get(
    'SELECT data, secrets FROM application_settings WHERE id = 1',
  )
  if (row === undefined) {
    const initialState: SettingsState = {
      secrets: { clientSecret: null, personalAccessToken: null, privateKey: null },
      settings: {
        github: {
          appId: '',
          auth: 'app',
          callbackUrl: '',
          clientId: '',
        },
        revision: 0,
        selection: { owners: [], repositories: [] },
      },
    }
    return new SettingsService(database, key, initialState, request, sessionToken)
  }
  const data = fields(row)
  let secrets: SettingsSecrets
  try {
    secrets = decryptSecrets(string(data.get('secrets')), key)
  } catch (error) {
    throw new Error(
      `The saved GitHub credentials can't be decrypted with ${directory}/settings.key. Restore that key, or delete the database to start over.`,
      { cause: error },
    )
  }
  const state = { secrets, settings: parseStored(parse(string(data.get('data')))) }
  return new SettingsService(database, key, state, request, sessionToken)
}
