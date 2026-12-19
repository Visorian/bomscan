/*
 * Turn the Go driver's -n trace into individual tool invocations. Each job gets only
 * its inputs, generated configuration and imported archives. No shell is involved.
 */
import { fields, parse, string } from '../../shared/json.ts'
import type { Job } from './go-build.ts'
import { resolvePath } from './go-fs.ts'

type Inputs = ReadonlyMap<string, Uint8Array>
const decoder = new TextDecoder()
const INCLUDE = /^\s*#\s*include\s+"(?<name>[^"]+)"/gmu
const HEADER_COPY =
  /^cp (\/(?:g|modules|s)\/.+\.h) (\/w\/b\d+\/[^/]+_(?:GOOS_GOARCH|GOOS|GOARCH)\.h)$/u
const TOOL = /^(?:GOROOT='' )?\/g\/pkg\/tool\/\w+\/(?<cmd>(?:asm|compile|link|pack) .+)$/u
const WORD = /"(?:[^"\\]|\\.)*"|[^\s"]+/gu
const SOURCE = /^(?:\.{0,2}\/).+\.(?:s|go|syso)$/u
const INTERNAL = ' # internal'
const SKIP = /^(?:$|#|go: downloading |mkdir -p |mv |rm -rf )/u
const BUILD_ID = /^(?:go tool |\/g\/pkg\/tool\/\w+\/)buildid -w /u

function contents(path: string, inputs: Inputs): string {
  const bytes = inputs.get(path)
  if (!bytes) {
    throw new Error(`The Go assembler needs missing input ${path}.`)
  }
  return decoder.decode(bytes)
}

/** Assembly can read the local package's headers and GOROOT/pkg/include. */
function headers(path: string, files: Set<string>, inputs: Inputs): void {
  for (const match of contents(path, inputs).matchAll(INCLUDE)) {
    const name = string(match.groups?.['name'])
    // The Go compiler generates this header.
    if (name === 'go_asm.h') {
      continue
    }
    const local = resolvePath(name, path.slice(0, path.lastIndexOf('/')))
    const header = inputs.has(local) ? local : resolvePath(name, '/g/pkg/include')
    if (!files.has(header)) {
      files.add(header)
      headers(header, files, inputs)
    }
  }
}

/** Go terminates embedcfg with }EOF on one line. Keep the closing brace. */
function config(lines: IterableIterator<string>, files: Set<string>, path: string): string {
  let data = ''
  for (const line of lines) {
    if (line.endsWith('EOF')) {
      data += line.slice(0, -3)
      if (path.endsWith('/embedcfg')) {
        for (const file of fields(fields(parse(data)).get('Files')).values()) {
          files.add(string(file))
        }
      }
      return data
    }
    if (line.startsWith('packagefile ')) {
      files.add(line.slice(line.lastIndexOf('=') + 1))
    }
    data += `${line}\n`
  }
  throw new Error(`Unterminated Go configuration ${path}`)
}

/** Quoted words in a dry run include paths with spaces and -trimpath values. */
function toolArgs(line: string, cwd: string, files: Set<string>, inputs: Inputs): string[] {
  const command = line.startsWith('go tool pack ')
    ? line.slice(8)
    : TOOL.exec(line)?.groups?.['cmd']
  const words = command?.match(WORD)
  if (!words || words.join(' ') !== command) {
    throw new Error(`Unsupported Go dry-run command ${line}`)
  }
  return words.map((word) => {
    const value = word.startsWith('"') ? string(parse(word)) : word
    // Import paths after -p can end with .go, too. Go prints source files as paths.
    if (!SOURCE.test(value)) {
      return value
    }
    const path = resolvePath(value, cwd)
    if (path.endsWith('.s') && !files.has(path)) {
      headers(path, files, inputs)
    }
    files.add(path)
    return path
  })
}

export function jobsFor(trace: string, inputs: Inputs): Job[] {
  const jobs: Job[] = []
  const lines = trace.replaceAll('$WORK/', '/w/').split('\n').values()
  let cwd = '/s'
  let args: Job['args'] = []
  let inject: Job['inject'] = {}
  let pkg = ''
  const files = new Set<string>()
  for (const raw of lines) {
    if (SKIP.test(raw)) {
      continue
    }
    const line = raw.endsWith(INTERNAL) ? raw.slice(0, -INTERNAL.length) : raw
    if (line.startsWith('cd ')) {
      cwd = resolvePath(line.slice(3))
    } else if (line.startsWith('cat >')) {
      const path = line.slice(5, line.indexOf(' <<'))
      inject[path] = config(lines, files, path)
    } else if (line.startsWith('echo ')) {
      inject[line.slice(line.indexOf('> ') + 2)] = ''
    } else if (line.startsWith('cp ')) {
      // Go stages platform headers for assembly in the package work directory.
      const copy = HEADER_COPY.exec(line)
      if (!copy) {
        throw new Error(`Unsupported Go dry-run command ${line}`)
      }
      inject[string(copy[2])] = contents(string(copy[1]), inputs)
    } else if (BUILD_ID.test(line)) {
      // The dry run identifies each completed archive and the final executable here.
      if (!pkg) {
        throw new Error(`Missing package for ${line}`)
      }
      jobs.push({ id: line.replace(BUILD_ID, ''), pkg, args, inject, files: [...files] })
      files.clear()
      inject = {}
      args = []
      pkg = ''
    } else {
      const argv = toolArgs(line, cwd, files, inputs)
      if (argv[0] === 'compile') {
        const name = argv.indexOf('-p')
        if (name === -1) {
          throw new Error('Go compile step has no package name.')
        }
        pkg = string(argv[name + 1])
      }
      if (argv[0] === 'link') {
        pkg = 'link'
      }
      // -trimpath clears the linker's GOROOT. Embedding the virtual SDK
      // directory changes the executable and the final filesystem digest.
      args.push(line.startsWith("GOROOT='' ") ? [cwd, argv, { GOROOT: '' }] : [cwd, argv])
    }
  }
  if (jobs.at(-1)?.pkg !== 'link') {
    throw new Error('Go dry run has no final link step. Choose a main package.')
  }
  return jobs
}
