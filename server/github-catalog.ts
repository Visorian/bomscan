import { boolean, fields, number, string } from '../shared/json.ts'
import { githubUrl } from '../shared/settings-model.ts'
import type { OwnerOption, RepositoryCatalog, RepositoryOption } from '../shared/settings-model.ts'
/*
 * The repositories a connection can read, by owner. A GitHub App reads each account it is
 * installed on with that installation's token; a token reads the repositories its user can.
 */
import { GitHubAccessError } from './github-access-error.ts'
import type { GitHubConnection } from './github-connect-data.ts'
import { GitHubError } from './github-error.ts'
import { GitHub, githubAppToken } from './github.ts'
import { SettingsError } from './settings-error.ts'

const UNPROCESSABLE = 422

interface AppIdentity {
  readonly id: string
  readonly installUrl: string
}

interface Installation {
  readonly id: string
  readonly login: string
  readonly manageUrl: string
}

const slugPattern = /^[\w-]+$/u
const collator = new Intl.Collator('en')

function identity(value: unknown): string {
  const id = number(value)
  if (!Number.isSafeInteger(id) || id < 1) {
    throw new TypeError('Invalid GitHub identifier.')
  }
  return String(id)
}

function repositoryOptions(values: readonly unknown[]): RepositoryOption[] {
  const repositories = values.map((value) => {
    const data = fields(value)
    return {
      fullName: string(data.get('full_name')).toLowerCase(),
      private: boolean(data.get('private')),
    }
  })
  return [
    ...new Map(repositories.map((repository) => [repository.fullName, repository])).values(),
  ].toSorted((first, second) => collator.compare(first.fullName, second.fullName))
}

function byLogin(first: OwnerOption, second: OwnerOption): number {
  return collator.compare(first.login.toLowerCase(), second.login.toLowerCase())
}

/** The App's installations that aren't suspended. */
function installations(values: readonly unknown[], app: AppIdentity): Installation[] {
  return values.flatMap((value) => {
    const data = fields(value)
    if (identity(data.get('app_id')) !== app.id || data.get('suspended_at') !== null) {
      return []
    }
    return [
      {
        id: identity(data.get('id')),
        login: string(fields(data.get('account')).get('login')),
        manageUrl: githubUrl(data.get('html_url')),
      },
    ]
  })
}

function appCredentials(connection: GitHubConnection): { appId: string; privateKey: string } {
  if (!connection.appId || connection.privateKey === null) {
    throw new SettingsError('Save the GitHub App ID and private key first.')
  }
  return { appId: connection.appId, privateKey: connection.privateKey }
}

/** A client authenticated as the App itself, which reads the App and its installations. */
function appClient(connection: GitHubConnection, request: typeof fetch): GitHub {
  return new GitHub(
    { auth: 'token', personalAccessToken: githubAppToken(appCredentials(connection)) },
    request,
  )
}

async function appIdentity(github: GitHub, connection: GitHubConnection): Promise<AppIdentity> {
  const data = fields((await github.get('/app')).data)
  const id = identity(data.get('id'))
  const slug = string(data.get('slug'))
  if (id !== connection.appId || !slugPattern.test(slug)) {
    throw new SettingsError('The GitHub App ID and private key do not match.')
  }
  if (connection.clientId && data.get('client_id') !== connection.clientId) {
    throw new SettingsError('The saved client ID does not belong to this GitHub App.')
  }
  return {
    id,
    installUrl: `https://github.com/apps/${encodeURIComponent(slug)}/installations/new`,
  }
}

/** Why an installation's repositories can't be read. */
function installationProblem(error: GitHubAccessError): string {
  return error.cause instanceof GitHubError && error.cause.status === UNPROCESSABLE
    ? 'The App does not have read access to Metadata, Contents and Actions on this account.'
    : 'The App has no access to this account.'
}

async function installedOwner(github: GitHub, installation: Installation): Promise<OwnerOption> {
  const owner = { login: installation.login, manageUrl: installation.manageUrl }
  try {
    const values = await github.list(
      '/installation/repositories?per_page=100',
      'repositories',
      installation.login,
    )
    return { ...owner, problem: null, repositories: repositoryOptions(values) }
  } catch (error) {
    if (!(error instanceof GitHubAccessError)) {
      throw error
    }
    return { ...owner, problem: installationProblem(error), repositories: [] }
  }
}

async function discoverApp(
  connection: GitHubConnection,
  request: typeof fetch,
): Promise<RepositoryCatalog> {
  const app = appClient(connection, request)
  const installed = new GitHub({ auth: 'app', ...appCredentials(connection) }, request)
  try {
    const identityData = await appIdentity(app, connection)
    const listed = installations(await app.list('/app/installations?per_page=100'), identityData)
    const owners = await Promise.all(
      listed.map(async (entry) => await installedOwner(installed, entry)),
    )
    return { auth: 'app', installUrl: identityData.installUrl, owners: owners.toSorted(byLogin) }
  } finally {
    app.close()
    installed.close()
  }
}

/** Repositories grouped by their owner's login. */
function ownersOf(values: readonly unknown[], manageUrl: string | null): OwnerOption[] {
  const groups = new Map<string, { login: string; values: unknown[] }>()
  for (const value of values) {
    const login = string(fields(fields(value).get('owner')).get('login'))
    const group = groups.get(login.toLowerCase()) ?? { login, values: [] }
    group.values.push(value)
    groups.set(login.toLowerCase(), group)
  }
  return [...groups.values()]
    .map((group) => ({
      login: group.login,
      manageUrl,
      problem: null,
      repositories: repositoryOptions(group.values),
    }))
    .toSorted(byLogin)
}

/** Every repository the connection can read, by owner. */
async function discoverRepositories(
  connection: GitHubConnection,
  request: typeof fetch,
): Promise<RepositoryCatalog> {
  if (connection.auth === 'app') {
    return await discoverApp(connection, request)
  }
  if (connection.personalAccessToken === null) {
    throw new SettingsError('Save a personal access token first.')
  }
  const github = new GitHub(
    { auth: 'token', personalAccessToken: connection.personalAccessToken },
    request,
  )
  try {
    const values = await github.list('/user/repos?per_page=100&sort=full_name')
    return { auth: 'token', installUrl: null, owners: ownersOf(values, null) }
  } finally {
    github.close()
  }
}

/** Confirms that the App ID, private key and client ID belong together. */
async function verifyApp(connection: GitHubConnection, request: typeof fetch): Promise<void> {
  const github = appClient(connection, request)
  try {
    await appIdentity(github, connection)
  } finally {
    github.close()
  }
}

/** The App's installations and repositories that a person's browser authorization can see. */
async function discoverUserInstallations(
  connection: GitHubConnection,
  token: string,
  request: typeof fetch,
): Promise<RepositoryCatalog> {
  const app = appClient(connection, request)
  const user = new GitHub({ auth: 'token', personalAccessToken: token }, request)
  try {
    const identityData = await appIdentity(app, connection)
    const listed = installations(
      await user.list('/user/installations?per_page=100', 'installations'),
      identityData,
    )
    const owners = await Promise.all(
      listed.map(async (entry) => ({
        login: entry.login,
        manageUrl: entry.manageUrl,
        problem: null,
        repositories: repositoryOptions(
          await user.list(
            `/user/installations/${entry.id}/repositories?per_page=100`,
            'repositories',
          ),
        ),
      })),
    )
    return { auth: 'app', installUrl: identityData.installUrl, owners: owners.toSorted(byLogin) }
  } finally {
    app.close()
    user.close()
  }
}

export { discoverRepositories, discoverUserInstallations, verifyApp }
