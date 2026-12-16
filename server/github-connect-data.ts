import type { GitHubAuth } from '../shared/settings-model.ts'

/** The saved GitHub connection with its secrets, for the server's own requests only. */
export interface GitHubConnection {
  readonly auth: GitHubAuth
  readonly appId: string
  readonly callbackUrl: string
  readonly clientId: string
  readonly clientSecret: string | null
  readonly personalAccessToken: string | null
  readonly privateKey: string | null
}
