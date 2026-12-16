/*
 * Settings and the repository catalog as the API sends them. The server and the page both parse
 * them with these functions, so a response the page accepts is one the server could have sent.
 */
import { array, boolean, fields, nullable, number, string } from './json.ts'

type GitHubAuth = 'app' | 'token'

/** The GitHub connection without its secrets: only whether each one is saved. */
interface GitHubSettings {
  readonly auth: GitHubAuth
  readonly appId: string
  readonly clientId: string
  readonly callbackUrl: string
  readonly hasPrivateKey: boolean
  readonly hasClientSecret: boolean
  readonly hasPersonalAccessToken: boolean
}

/**
 * What bomscan reads: whole owners, which include the repositories they gain later, and single
 * repositories, by lowercase name.
 */
interface RepositorySelection {
  readonly owners: readonly string[]
  readonly repositories: readonly string[]
  /** Public-only sources. API requests can use a session or PAT, but checkouts stay anonymous. */
  readonly publicRepositories?: readonly string[]
}

interface Settings {
  /** Counts saves, so a page that saves over a newer change is refused. */
  readonly revision: number
  readonly github: GitHubSettings
  readonly selection: RepositorySelection
}

interface RepositoryOption {
  /** `owner/name` in lowercase. */
  readonly fullName: string
  readonly private: boolean
}

/** An owner the connection can read, with its repositories. */
interface OwnerOption {
  /** The login as GitHub spells it. */
  readonly login: string
  /** The App installation's settings page, for an App connection. */
  readonly manageUrl: string | null
  /** Why its repositories can't be read, such as an installation without Actions access. */
  readonly problem: string | null
  readonly repositories: readonly RepositoryOption[]
}

interface RepositoryCatalog {
  readonly auth: GitHubAuth
  readonly owners: readonly OwnerOption[]
  /** Where the App is installed on another account, for an App connection. */
  readonly installUrl: string | null
}

const repositoryName = /^[\w.-]+\/[\w.-]+$/u
const githubPrefix = /^https:\/\/github\.com\//u
const cloneSuffix = /(?:\.git\/?|\/)$/u
const publicRepositoryName = /^[a-z0-9][a-z0-9-]*\/(?!\.{1,2}$)[\w.-]+$/u
const ownerName = /^[\w.-]+$/u

function auth(value: unknown): GitHubAuth {
  if (value !== 'app' && value !== 'token') {
    throw new TypeError('Invalid GitHub authentication method.')
  }
  return value
}

function names(value: unknown, pattern: RegExp): string[] {
  const result = array(value).map((entry) => string(entry).toLowerCase())
  if (result.some((entry) => !pattern.test(entry))) {
    throw new TypeError('Invalid owner or repository name.')
  }
  return [...new Set(result)].toSorted()
}

function githubUrl(value: unknown): string {
  const url = new URL(string(value))
  if (url.origin !== 'https://github.com' || url.username || url.password) {
    throw new TypeError('Invalid GitHub URL.')
  }
  return url.href
}

function publicRepositoryNames(value: unknown): string[] {
  return names(
    array(value).map((entry) =>
      string(entry).trim().toLowerCase().replace(githubPrefix, '').replace(cloneSuffix, ''),
    ),
    publicRepositoryName,
  )
}

function parseSelection(value: unknown): RepositorySelection {
  const data = fields(value)
  const publicNames = publicRepositoryNames(data.get('publicRepositories') ?? [])
  return {
    owners: names(data.get('owners'), ownerName),
    ...(publicNames.length > 0 ? { publicRepositories: publicNames } : {}),
    repositories: names(data.get('repositories'), repositoryName),
  }
}

function parseSettings(value: unknown): Settings {
  const data = fields(value)
  const github = fields(data.get('github'))
  const revision = number(data.get('revision'))
  if (!Number.isSafeInteger(revision) || revision < 0) {
    throw new TypeError('Invalid settings revision.')
  }
  return {
    github: {
      appId: string(github.get('appId')),
      auth: auth(github.get('auth')),
      callbackUrl: string(github.get('callbackUrl')),
      clientId: string(github.get('clientId')),
      hasClientSecret: boolean(github.get('hasClientSecret')),
      hasPersonalAccessToken: boolean(github.get('hasPersonalAccessToken')),
      hasPrivateKey: boolean(github.get('hasPrivateKey')),
    },
    revision,
    selection: parseSelection(data.get('selection')),
  }
}

function repositoryOption(value: unknown): RepositoryOption {
  const data = fields(value)
  const fullName = string(data.get('fullName'))
  if (!repositoryName.test(fullName)) {
    throw new TypeError('Invalid repository name.')
  }
  return { fullName: fullName.toLowerCase(), private: boolean(data.get('private')) }
}

function ownerOption(value: unknown): OwnerOption {
  const data = fields(value)
  const login = string(data.get('login'))
  if (!ownerName.test(login)) {
    throw new TypeError('Invalid owner name.')
  }
  return {
    login,
    manageUrl: nullable(data.get('manageUrl'), githubUrl),
    problem: nullable(data.get('problem'), string),
    repositories: array(data.get('repositories')).map((entry) => repositoryOption(entry)),
  }
}

function parseRepositoryCatalog(value: unknown): RepositoryCatalog {
  const data = fields(value)
  return {
    auth: auth(data.get('auth')),
    installUrl: nullable(data.get('installUrl'), githubUrl),
    owners: array(data.get('owners')).map((entry) => ownerOption(entry)),
  }
}

export { githubUrl, parseRepositoryCatalog, parseSelection, parseSettings, publicRepositoryNames }
export type {
  GitHubAuth,
  GitHubSettings,
  OwnerOption,
  RepositoryCatalog,
  RepositoryOption,
  RepositorySelection,
  Settings,
}
