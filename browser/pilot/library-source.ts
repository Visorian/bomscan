import { fields, optional } from '../../shared/json.ts'
import { packageAt } from './javascript-npm.ts'
import { javascriptPlan } from './javascript.ts'
import type { BuildLog } from './messages.ts'
import type { BuildRequest } from './repository.ts'

type Files = ReadonlyMap<string, Uint8Array>
type Scripts = ReadonlyMap<string, unknown>

// Match whole commands against short lists. Unlisted commands and shell syntax
// never match, so the project's own script runs.
const COMPILE =
  /^(?:tsc|tshy|tsdown|tsup|unbuild|obuild|rollup|esbuild|ts-scripts build)(?: +[\w@./:=*,-]+)*$/u
// These remove old output or update the documentation.
const PREPARE = /^(?:(?:shx )?rm|rimraf|automd)(?: +[\w@./:=*,-]+)*$/u
// These may only follow the last compiler, where they can no longer change its input.
const FINISH =
  /^(?:(?:shx )?(?:cp|mv|rm|mkdir|touch|chmod)(?: +[\w@./:=*,{}-]+)+|(?:node(?: --input-type=module)?|json -I -f [\w./-]+) -e "(?:[^"\\]|\\.)*")$/u
const RUN = /^p?npm run (?:(?<single>[\w:-]+)|"\/\^(?<prefix>[\w:-]+)\.\*\/")$/u
const NOT_SOURCE = /^(?:dist|apps|packages)\//u

/** The commands a package script runs. An empty command stands for one that cannot be resolved. */
function commands(scripts: Scripts, name: string, active: readonly string[] = []): string[] {
  if (active.includes(name)) {
    return ['']
  }
  return [`pre${name}`, name, `post${name}`].flatMap((event) => {
    const script = scripts.get(event)
    if (typeof script !== 'string') {
      return event === name ? [''] : []
    }
    return script.split('&&').flatMap((part) => {
      const command = part.trim()
      const { single, prefix } = RUN.exec(command)?.groups ?? {}
      const names = [...scripts.keys()].filter((key) =>
        prefix === undefined ? key === single : key.startsWith(prefix),
      )
      return names.length > 0
        ? names.flatMap((key) => commands(scripts, key, [...active, name]))
        : [command]
    })
  })
}

/**
 * The source entries of a library whose build script only calls compilers.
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
    !steps.every((step, i) =>
      i > last ? FINISH.test(step) : COMPILE.test(step) || PREPARE.test(step),
    )
  ) {
    return []
  }
  try {
    const { entries } = javascriptPlan(files, '')
    return entries.some((path) => NOT_SOURCE.test(path)) ? [] : entries
  } catch {
    return []
  }
}

/** Bundle the source entries if there are any. Otherwise, or if that fails, run the script. */
export async function sourceFirst<T, U>(
  entries: readonly string[],
  bundle: () => Promise<T>,
  script: () => Promise<U>,
  log: BuildLog,
): Promise<{ bundle?: T; generated?: U }> {
  if (entries.length > 0) {
    try {
      return { bundle: await bundle() }
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      log(`Could not bundle ${entries.join(', ')}. Running the build script. ${reason}`)
    }
  }
  return { generated: await script() }
}
