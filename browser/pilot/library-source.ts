import type { BuildRequest } from '../../shared/findings-model.ts'
import { fields, optional } from '../../shared/json.ts'
import { packageAt, publicLibrary } from './javascript-npm.ts'
import { javascriptPlan } from './javascript.ts'
import type { BuildLog } from './messages.ts'
import { pnpmVersion } from './pnpm-tool.ts'
import { libraryPins } from './pnpm-workspace.ts'
import { readYaml } from './pnpm-yaml.ts'
import type { ProductionPackage } from './production-files.ts'

type Files = ReadonlyMap<string, Uint8Array>
type Scripts = ReadonlyMap<string, unknown>

// Match whole commands against short lists. Unlisted commands and shell syntax
// never match, so the project's own script runs.
const COMPILE =
  /^(?:tsc|tshy|tsdown|tsup|unbuild|obuild|rollup|esbuild|ts-scripts build)(?: +[\w@./:=*,-]+)*$/u
const CLEAN = /^(?:(?:shx )?rm(?: -rf?)?|rimraf)(?: dist(?:\/[\w.*{},-]+)*\/?)+$/u
// Only rearrange compiler output, add package metadata or drop fields from its copy.
const PACKAGE =
  /^(?:(?:shx )?cp(?: -r)?(?: (?:dist(?:\/[\w.*{},-]+)*\/?|package\.json|README\.md|LICENSE))+ dist(?:\/[\w.*{},-]+)*\/?|(?:shx )?touch dist\/[\w.-]+\.d\.ts|json -I -f dist\/package\.json -e "(?:this\.\w+=(?:false|undefined);? ?)+")$/u
// An inline loop over the type declarations in dist. It may load the Rollup config,
// which the compiler already ran, but no other project file.
const DECLARATIONS =
  /^node(?: --input-type=module)? -e "(?:import (?:\{ \w+ \}|\w+) from '(?:shelljs|\.\/rollup\.config\.mjs)'; |const \{ find, sed \} = shelljs; )*(?:require\('shelljs'\)\.)?find\('dist\/[\w*/]*\.d\.ts'\)\.forEach\((?<edit>[^"`]*)\);?"$/u
const EDIT_CALL =
  /\b(?:forEach|sed|RegExp|slice|replace|renameSync|require(?=\('(?:shelljs|fs)'\)))\(/gu
const OTHER_CALL = /[\w$)\]]\s*\(|\.[cm]?js'/u
const RUN = /^p?npm run (?:(?<single>[\w:-]+)|"\/\^(?<prefix>[\w:-]+)\.\*\/")$/u
const NOT_SOURCE = /^(?:dist|apps|packages)\//u
const MAX_STEPS = 100

/** The commands a package script runs, or none if a script is missing or there are too many. */
function commands(scripts: Scripts, name: string): string[] {
  const steps: string[] = []
  let queue = [`npm run ${name}`]
  // The limit also ends scripts that call themselves.
  for (let count = 0; queue.length > 0; count++) {
    const [command = '', ...rest] = queue
    const { single, prefix } = RUN.exec(command)?.groups ?? {}
    if (single === undefined && prefix === undefined) {
      steps.push(command)
      queue = rest
    } else {
      const names =
        prefix === undefined
          ? [single ?? '']
          : [...scripts.keys()].filter((key) => key.startsWith(prefix))
      const texts = names.flatMap((key) => [
        scripts.get(`pre${key}`) ?? [],
        scripts.get(key),
        scripts.get(`post${key}`) ?? [],
      ])
      const next = texts.flat().map((text) => (typeof text === 'string' ? text.split('&&') : ['']))
      queue = [...next.flat().map((part) => part.trim()), ...rest]
    }
    if (count + queue.length > MAX_STEPS) {
      return []
    }
  }
  return steps
}

function cleans(step: string) {
  return step === 'automd' || (CLEAN.test(step) && !step.includes('..'))
}

function packages(step: string) {
  const edit = DECLARATIONS.exec(step)?.groups?.['edit']
  return edit === undefined
    ? PACKAGE.test(step) && !step.includes('..')
    : !OTHER_CALL.test(edit.replaceAll(EDIT_CALL, ''))
}

function sourceEntries(files: Files): string[] {
  try {
    const { entries } = javascriptPlan(files, '')
    return entries.some((path) => NOT_SOURCE.test(path)) ? [] : entries
  } catch {
    return []
  }
}

/**
 * The source entries of a library whose build script only compiles and packages it.
 * Empty if the script must run. A Dockerfile, a Go build or a server that a `start` script
 * launches can need the generated files. The caller reports the first two as a `consumer`.
 */
export function librarySource(
  files: Files,
  mode: BuildRequest['scripts'],
  consumer: boolean,
): string[] {
  if (mode === 'run' || consumer) {
    return []
  }
  const manifest = packageAt(files, 'package.json')
  const scripts = optional(manifest.get('scripts'), fields) ?? new Map<string, unknown>()
  if (scripts.has('start') || !['exports', 'module', 'main'].some((key) => manifest.has(key))) {
    return []
  }
  const steps = commands(scripts, 'build')
  const last = steps.findLastIndex((step) => COMPILE.test(step))
  if (
    last === -1 ||
    !steps.every((step, i) => cleans(step) || (i > last ? packages(step) : COMPILE.test(step)))
  ) {
    return []
  }
  return sourceEntries(files)
}

export interface LockedLibrary {
  entries: string[]
  pins: ReadonlyMap<string, ProductionPackage>
}

/**
 * The source entries and locked runtime dependencies of a public pnpm library. Together they
 * replace a build script that runs project code. Undefined if the script must run. If no
 * `script` can run, a lockfile that Bomscan cannot follow ends the scan instead.
 */
export function lockedLibrary(
  files: Files,
  mode: BuildRequest['scripts'],
  consumer: boolean,
  log: BuildLog,
  script = true,
): LockedLibrary | undefined {
  if (
    mode === 'run' ||
    mode === 'skip' ||
    consumer ||
    files.has('package-lock.json') ||
    pnpmVersion(files) === undefined ||
    !publicLibrary(packageAt(files, 'package.json'))
  ) {
    return undefined
  }
  const entries = sourceEntries(files)
  if (entries.length === 0) {
    return undefined
  }
  try {
    // The reader behind the pins skips what it does not know. Refuse such a lockfile first.
    readYaml(new TextDecoder().decode(files.get('pnpm-lock.yaml')))
    const pins = libraryPins(files)
    if (!pins && !script) {
      throw new Error('The pnpm lockfile has configuration dependencies.')
    }
    return pins && pins.size > 0 ? { entries, pins } : undefined
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    if (!script) {
      throw new Error(`Could not follow the runtime dependencies. ${reason}`, { cause: error })
    }
    log(`Could not follow the runtime dependencies. Running the build script. ${reason}`)
    return undefined
  }
}

/** Bundle the source entries if there are any. Otherwise, or if that fails, run the script.
 * Without a script, a failed bundle ends the scan. */
export async function sourceFirst<T, U>(
  entries: readonly string[],
  bundle: () => Promise<T>,
  script: (() => Promise<U>) | undefined,
  log: BuildLog,
): Promise<{ bundle?: T; generated?: U }> {
  if (entries.length > 0) {
    try {
      return { bundle: await bundle() }
    } catch (error) {
      if (!script) {
        throw error
      }
      const reason = error instanceof Error ? error.message : String(error)
      log(`Could not bundle ${entries.join(', ')}. Running the build script. ${reason}`)
    }
  }
  return script ? { generated: await script() } : {}
}
