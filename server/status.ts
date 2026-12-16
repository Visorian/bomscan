import type { SettingsService } from './settings.ts'

export interface ApplicationStatus {
  readonly browserBuild?: true
  readonly runtime: {
    readonly name: 'Bun' | 'Node.js' | 'Browser'
    readonly version: string
    readonly browser?: true
    readonly acrLoginServer?: string
  }
  readonly github: {
    readonly login?: string
    readonly tokenConfigured?: true
    readonly connected: boolean
    readonly publicRepositories?: true
  }
}

export function isBrowserBuild(): boolean {
  return process.env['BOMSCAN_BROWSER_BUILD'] === '1'
}

// Azure can append a DNS hash to the registry name. Never publish a URL or credentials.
const acrHostname = /^(?=[a-z0-9-]{5,63}\.)[a-z0-9]{5,50}(?:-[a-z0-9]+)?\.azurecr\.io$/u

/** What the server runs on, and whether the chosen GitHub connection has its credentials. */
export function applicationStatus(
  settings: SettingsService,
  login?: string | null,
): ApplicationStatus {
  const bun = process.versions['bun']
  const browser = isBrowserBuild()
  const acrLoginServer = process.env['BOMSCAN_ACR_LOGIN_SERVER']?.trim().toLowerCase()
  const connected = settings.configured()
  return {
    ...(browser ? { browserBuild: true } : {}),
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
      ...(browser ? { browser: true as const } : {}),
      ...(!browser && acrLoginServer !== undefined && acrHostname.test(acrLoginServer)
        ? { acrLoginServer }
        : {}),
    },
  }
}
