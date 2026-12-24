import type { SettingsService } from './settings.ts'

export interface ApplicationStatus {
  readonly runtime: {
    readonly name: 'Bun' | 'Node.js' | 'Browser'
    readonly version: string
    readonly acrLoginServer?: string
  }
  readonly github: {
    readonly login?: string
    readonly tokenConfigured?: true
    readonly connected: boolean
    readonly publicRepositories?: true
  }
}

// Azure can append a DNS hash to the registry name. Never publish a URL or credentials.
const acrHostname = /^(?=[a-z0-9-]{5,63}\.)[a-z0-9]{5,50}(?:-[a-z0-9]+)?\.azurecr\.io$/u

/** What the server runs on, and whether the chosen GitHub connection has its credentials. */
export function applicationStatus(
  settings: SettingsService,
  login?: string | null,
): ApplicationStatus {
  const bun = process.versions['bun']
  const acrLoginServer = process.env['BOMSCAN_ACR_LOGIN_SERVER']?.trim().toLowerCase()
  const connected = settings.configured()
  return {
    github: {
      connected,
      ...(connected && settings.read().github.auth === 'token'
        ? { tokenConfigured: true as const }
        : {}),
      ...(typeof login === 'string' ? { login } : {}),
      ...((settings.selection().publicRepositories?.length ?? 0) > 0
        ? { publicRepositories: true as const }
        : {}),
    },
    runtime: {
      name: bun === undefined ? 'Node.js' : 'Bun',
      version: bun ?? process.versions.node,
      ...(acrLoginServer !== undefined && acrHostname.test(acrLoginServer)
        ? { acrLoginServer }
        : {}),
    },
  }
}
