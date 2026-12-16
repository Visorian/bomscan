/*
 * The computed-SBOM settings as `GET /api/computed` answers them, and their parser: the server and
 * the page read them through `parseComputedSettings`, so a changed response fails there.
 */
import { array, boolean, fields, string } from './json.ts'

interface ComputedDockerfile {
  readonly path: string
  readonly service: string
  /** Whether a refresh computes it while the repository's switch is on. */
  readonly enabled: boolean
  /** The build context: the repository root, or the Dockerfile's own directory. */
  readonly context: 'root' | 'directory'
}

interface ComputedRepository {
  readonly repository: string
  readonly enabled: boolean
  /** The Dockerfiles the default branch had at the last refresh. */
  readonly dockerfiles: readonly ComputedDockerfile[]
  /** The CI artifact the stored inventory was read from. */
  readonly authoritative: 'bomscan-sboms.json' | null
}

/** Where computed builds run: the native engine on this host, or the engine in an unkernel guest. */
type EngineRuntime = 'native' | 'unkernel'

/** What one runtime lacks to run computed builds. */
interface RuntimeProblems {
  readonly runtime: EngineRuntime
  readonly missing: readonly string[]
}

/** Where this server runs computed builds, how that was decided, and what kept it from others. */
interface RuntimeChoice {
  /** The runtime builds use; null when `auto` found neither usable. */
  readonly runtime: EngineRuntime | null
  /** Whether BOMSCAN_ENGINE_RUNTIME named the runtime or `auto` picked it. */
  readonly picked: 'configured' | 'auto'
  /**
   * What keeps builds from running, by runtime: what the configured runtime lacks, or what both
   * lack when `auto` found neither usable. Empty when builds can run.
   */
  readonly missing: readonly RuntimeProblems[]
  /** What the native check found missing when `auto` fell back to unkernel; empty otherwise. */
  readonly nativeMissing: readonly string[]
}

interface ComputedSettings {
  readonly browser?: true
  /** Where this host runs the engine's builds, and what it lacks when it can't. */
  readonly engine: RuntimeChoice
  readonly repositories: readonly ComputedRepository[]
}

function authoritativeOf(value: unknown): ComputedRepository['authoritative'] {
  if (value === null || value === 'bomscan-sboms.json') {
    return value
  }
  throw new TypeError('Invalid authoritative artifact.')
}

function contextOf(value: unknown): ComputedDockerfile['context'] {
  if (value === 'root' || value === 'directory') {
    return value
  }
  throw new TypeError('Invalid build context.')
}

function runtimeOf(value: unknown): EngineRuntime {
  if (value === 'native' || value === 'unkernel') {
    return value
  }
  throw new TypeError('Invalid engine runtime.')
}

function pickedOf(value: unknown): RuntimeChoice['picked'] {
  if (value === 'configured' || value === 'auto') {
    return value
  }
  throw new TypeError('Invalid engine runtime choice.')
}

function stringsOf(value: unknown): string[] {
  return array(value).map((entry) => string(entry))
}

function parseRuntimeChoice(value: unknown): RuntimeChoice {
  const data = fields(value)
  const runtime = data.get('runtime') ?? null
  return {
    missing: array(data.get('missing')).map((entry) => {
      const problems = fields(entry)
      return {
        missing: stringsOf(problems.get('missing')),
        runtime: runtimeOf(problems.get('runtime')),
      }
    }),
    nativeMissing: stringsOf(data.get('nativeMissing')),
    picked: pickedOf(data.get('picked')),
    runtime: runtime === null ? null : runtimeOf(runtime),
  }
}

function parseComputedSettings(value: unknown): ComputedSettings {
  const data = fields(value)
  return {
    ...(data.get('browser') === true ? { browser: true as const } : {}),
    engine: parseRuntimeChoice(data.get('engine')),
    repositories: array(data.get('repositories')).map((entry) => {
      const repository = fields(entry)
      return {
        authoritative: authoritativeOf(repository.get('authoritative') ?? null),
        dockerfiles: array(repository.get('dockerfiles')).map((item) => {
          const dockerfile = fields(item)
          return {
            context: contextOf(dockerfile.get('context')),
            enabled: boolean(dockerfile.get('enabled')),
            path: string(dockerfile.get('path')),
            service: string(dockerfile.get('service')),
          }
        }),
        enabled: boolean(repository.get('enabled')),
        repository: string(repository.get('repository')),
      }
    }),
  }
}

export { parseComputedSettings }
export type {
  ComputedDockerfile,
  ComputedRepository,
  ComputedSettings,
  EngineRuntime,
  RuntimeChoice,
  RuntimeProblems,
}
