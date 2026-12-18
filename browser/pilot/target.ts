import { array, fields, parse, string } from '../../shared/json.ts'

const decoder = new TextDecoder()
const MAIN = /^\s*package\s+main\b/mu
const SCRIPT = /\.[cm]?[jt]sx?$/u
const COMMAND = /^cmd\/[^/]+$/u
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

function mainPackage(files: ReadonlyMap<string, Uint8Array>): string {
  const commands = new Set<string>()
  for (const [file, bytes] of files) {
    if (!file.endsWith('.go') || file.endsWith('_test.go')) {
      continue
    }
    const dir = file.slice(0, Math.max(0, file.lastIndexOf('/')))
    if ((!dir || COMMAND.test(dir)) && MAIN.test(decoder.decode(bytes))) {
      if (!dir) {
        return '.'
      }
      commands.add(dir)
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

export function targetFor(
  files: ReadonlyMap<string, Uint8Array>,
  entry: string,
  recipe?: Uint8Array,
): { language: 'JavaScript' | 'Go'; entry: string; images: string[] } {
  const hints = recipe ? fields(parse(decoder.decode(recipe))) : new Map<string, unknown>()
  const images = array(hints.get('images') ?? []).map((image) => string(image))
  const go = string(hints.get('goEntry') ?? '')
  const js = string(hints.get('jsEntry') ?? '')
  const requested = entry || (go && js ? '' : go || js)
  if (requested ? SCRIPT.test(requested) : !files.has('go.mod')) {
    return { language: 'JavaScript', entry: requested, images }
  }
  return {
    language: 'Go',
    entry: requested ? goEntry(requested) : mainPackage(files),
    images,
  }
}
