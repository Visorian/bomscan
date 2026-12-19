import { array, fields, parse, string } from '../../shared/json.ts'
import type { RunnerPlan, YarnRunnerPlan } from './runner.ts'
import { runtimePlan } from './runtime.ts'
import type { RuntimePlan } from './runtime.ts'
import type { StaticAlpinePlan } from './static-alpine.ts'

const decoder = new TextDecoder()
const SCRIPT = /\.[cm]?[jt]sx?$/u
const PATH = /^[\w@.-]+(?:\/[\w@.-]+)*$/u
const TRAILING = /\/$/u

/** Resolve one local package, never a flag, module URL or wildcard. */
function goEntry(path: string): string {
  const clean = path.replace(TRAILING, '')
  if (clean === '.') {
    return clean
  }
  const dir = clean.startsWith('./') ? clean.slice(2) : clean
  if (
    !PATH.test(dir) ||
    dir.split('/').some((part) => part === '..' || part === '.' || part === '...')
  ) {
    throw new Error('Choose a single Go package directory inside the project.')
  }
  return `./${dir}`
}

// Use the target toolchain's package discovery, including filename suffixes,
// build constraints and cgo exclusions. Other lines can be module diagnostics.
export function mainPackage(listing: string, requireSingle = false): string {
  const commands = new Set<string>()
  for (const dir of listing.split('\n')) {
    if (dir === '/s') {
      // A standalone build prefers the root. When replacing a missing
      // Dockerfile input we need one unambiguous command.
      if (!requireSingle) {
        return '.'
      }
      commands.add('.')
    }
    if (dir.startsWith('/s/cmd/')) {
      commands.add(dir.slice(3))
    }
  }
  const [command] = commands
  if (commands.size === 1 && command !== undefined) {
    return goEntry(command)
  }
  if (commands.size === 0) {
    throw new Error('No Go main package at the root or under cmd/. Choose the package directory.')
  }
  throw new Error(`Choose a Go entry from ${[...commands].toSorted().join(', ')}.`)
}

export interface ScriptSettings {
  script?: string
  environment?: Record<string, string>
  copies?: { source: string; path: string }[]
  outputs?: string[]
}

function runnerPlan(value: unknown): RunnerPlan {
  const plan = fields(value)
  return {
    base: string(plan.get('base')),
    apk: array(plan.get('apk') ?? []).map((name) => string(name)),
    version: string(plan.get('version')),
    workdir: string(plan.get('workdir')),
    packages: array(plan.get('packages')).map((name) => string(name)),
    global: plan.get('global') === true,
    removeNpm: plan.get('removeNpm') === true,
    standalone: plan.get('standalone') === true,
    ...(plan.has('overrides') ? { overrides: string(plan.get('overrides')) } : {}),
  }
}

function runnerYarnPlan(value: unknown): YarnRunnerPlan {
  const plan = fields(value)
  return {
    base: string(plan.get('base')),
    workdir: string(plan.get('workdir')),
    apk: array(plan.get('apk') ?? []).map((name) => string(name)),
    upgrade: plan.get('upgrade') === true,
    removeNpm: plan.get('removeNpm') === true,
    copyPackageJson: plan.get('copyPackageJson') === true,
  }
}

function staticAlpinePlan(value: unknown): StaticAlpinePlan {
  const plan = fields(value)
  return {
    base: string(plan.get('base')),
    packages: array(plan.get('packages') ?? []).map((name) => string(name)),
    upgrade: plan.get('upgrade') === true,
  }
}

function scriptSettings(hints: ReadonlyMap<string, unknown>): ScriptSettings {
  const script = hints.get('script')
  if (typeof script !== 'string') {
    return {}
  }
  const settings: ScriptSettings = { script }
  if (hints.has('scriptEnv')) {
    const env = fields(hints.get('scriptEnv'))
    settings.environment = Object.fromEntries([...env].map(([key, value]) => [key, string(value)]))
  }
  if (hints.has('scriptCopies')) {
    settings.copies = array(hints.get('scriptCopies')).map((item) => {
      const pair = fields(item)
      return { source: string(pair.get('source')), path: string(pair.get('path')) }
    })
  }
  if (hints.has('scriptOutputs')) {
    settings.outputs = array(hints.get('scriptOutputs')).map((path) => string(path))
  }
  return settings
}

export function targetFor(
  files: ReadonlyMap<string, Uint8Array>,
  entry: string,
  recipe?: Uint8Array,
): ScriptSettings & {
  language: 'JavaScript' | 'Go'
  entry: string
  images: string[]
  runtime?: RuntimePlan
  runner?: RunnerPlan
  runnerYarn?: YarnRunnerPlan
  staticBase?: string
  staticAlpine?: StaticAlpinePlan
} {
  const hints = recipe ? fields(parse(decoder.decode(recipe))) : new Map<string, unknown>()
  const images = array(hints.get('images') ?? []).map((image) => string(image))
  const settings = entry ? { images } : { images, ...scriptSettings(hints) }
  const go = string(hints.get('goEntry') ?? '')
  const js = string(hints.get('jsEntry') ?? '')
  const requested = entry || (go && js ? '' : go || js)
  if (requested ? SCRIPT.test(requested) : !files.has('go.mod')) {
    return {
      language: 'JavaScript',
      entry: requested,
      ...settings,
      ...(!entry && hints.has('staticBase') ? { staticBase: string(hints.get('staticBase')) } : {}),
      ...(!entry && hints.has('staticAlpine')
        ? { staticAlpine: staticAlpinePlan(hints.get('staticAlpine')) }
        : {}),
      ...(!entry && hints.has('runner') ? { runner: runnerPlan(hints.get('runner')) } : {}),
      ...(!entry && hints.has('runnerYarn')
        ? { runnerYarn: runnerYarnPlan(hints.get('runnerYarn')) }
        : {}),
    }
  }
  const runtime = !entry && hints.has('runtime') ? fields(hints.get('runtime')) : undefined
  const prebuilt = runtime?.get('prebuilt')
  const existing =
    typeof prebuilt === 'string' &&
    (files.has(prebuilt) || [...files.keys()].some((path) => path.startsWith(`${prebuilt}/`)))
  return {
    language: 'Go',
    entry: requested ? goEntry(requested) : '',
    ...settings,
    ...(runtime && !existing ? { runtime: runtimePlan(runtime) } : {}),
  }
}
