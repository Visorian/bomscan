import { fields, optional } from '../../shared/json.ts'
import type { Manifest } from './javascript-npm.ts'

// Read a deliberately small subset of config files as data. Unrecognized syntax
// never reaches a JS runtime, including environment lookups and plugin calls.
const TOKEN = /\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|'[^'\\\r\n]*'|"[^"\\\r\n]*"|[\w$.]+|\|\||\?\?|\S/gu
const ENV = /^process\.env\.[\w$]+$/u
const IDENTIFIER = /^[a-z_$][\w$]*$/iu
const CLOSE = new Map([
  ['{', '}'],
  ['[', ']'],
  ['(', ')'],
])
const decoder = new TextDecoder()

function literal(tokens: string[] = []) {
  const [first = ''] = tokens
  return tokens.length === 1 && (first.startsWith("'") || first.startsWith('"'))
    ? first.slice(1, -1)
    : undefined
}

// Split only top-level members of an object, array, or call.
function members(tokens: string[], open: string) {
  const result: string[][] = []
  if (tokens[0] !== open || tokens.at(-1) !== CLOSE.get(open)) {
    return result
  }
  const ends: string[] = []
  let item: string[] = []
  for (const token of tokens.slice(1, -1)) {
    const end = CLOSE.get(token)
    if (end !== undefined) {
      ends.push(end)
    } else if ((token === '}' || token === ']' || token === ')') && ends.pop() !== token) {
      return []
    }
    if (token === ',' && ends.length === 0) {
      result.push(item)
      item = []
    } else {
      item.push(token)
    }
  }
  if (item.length > 0) {
    result.push(item)
  }
  return ends.length > 0 ? [] : result
}

function properties(tokens: string[] = []) {
  const result = new Map<string, string[]>()
  for (const [key, colon, ...value] of members(tokens, '{')) {
    if (key !== undefined && colon === ':') {
      result.set(literal([key]) ?? key, value)
    }
  }
  return result
}

function config(bytes: Uint8Array) {
  const tokens = (decoder.decode(bytes).match(TOKEN) ?? []).filter(
    (t) => !t.startsWith('//') && !t.startsWith('/*'),
  )
  const start = tokens.indexOf('export')
  if (
    start === -1 ||
    tokens[start + 1] !== 'default' ||
    tokens.some((t) => t === "'" || t === '"' || t === '`' || t === '/')
  ) {
    return properties()
  }
  if (tokens.at(-1) === ';') {
    tokens.pop()
  }
  const value = tokens.slice(start + 2)
  return properties(value[0] === 'defineConfig' ? members(value.slice(1), '(')[0] : value)
}

function replacements(plugins: string[] = []) {
  const values = new Map<string, string>()
  for (const [name, ...call] of members(plugins, '[')) {
    if (name !== 'replace') {
      continue
    }
    const options = properties(members(call, '(')[0])
    const delimiters = members(options.get('delimiters') ?? [], '[')
    // Only the literal, unbounded form of @rollup/plugin-replace.
    if (delimiters.length !== 2 || !delimiters.every((part) => literal(part) === '')) {
      return null
    }
    options.delete('delimiters')
    options.delete('preventAssignment')
    for (const [key, tokens] of options) {
      const [variable, operator] = tokens
      const fallback =
        variable !== undefined && ENV.test(variable) && (operator === '||' || operator === '??')
      const value = literal(fallback ? tokens.slice(2) : tokens)
      if (!IDENTIFIER.test(key) || value === undefined) {
        return null
      }
      values.set(key, value)
    }
  }
  return values
}

export interface BrowserBundle {
  readonly output: string
  readonly replacements: ReadonlyMap<string, string>
  readonly name: string | undefined
}

// Recognize plain entry paths. Never forward a script or its flags to the compiler.
const BUILD_SCRIPT = /^(?:esbuild|tsup)\s+(?<entry>[\w@./-]+)(?:\s+--[\w-]+(?:=[\w@./-]+)?)*$/u
const CONFIG_COMMAND = /^(?<tool>rollup|tsup)(?:\s+(?:-c|--config)(?:[=\s]+(?<path>[\w./-]+))?)?$/u
const CONFIG_SUFFIXES = ['ts', 'js', 'mts', 'mjs', 'cts', 'cjs']
function local(dir: string, file: string) {
  return dir + (file.startsWith('./') ? file.slice(2) : file)
}

interface Configured {
  readonly entries: Set<string>
  readonly browser: Map<string, BrowserBundle>
}

export function configuredEntries(
  files: ReadonlyMap<string, Uint8Array>,
  manifests: ReadonlyMap<string, Manifest>,
  sourceFile: (path: string) => boolean,
  log?: (message: string) => void,
): Configured {
  const browser = new Map<string, BrowserBundle>()
  let entries = new Set<string>()
  for (const [dir, manifest] of manifests) {
    const scripts = optional(manifest.get('scripts'), fields)
    for (const script of new Set(scripts?.values())) {
      if (typeof script !== 'string' || script === 'rollup') {
        continue
      }
      const direct = BUILD_SCRIPT.exec(script.trim())?.groups?.['entry']
      if (direct !== undefined) {
        const input = local(dir, direct)
        if (sourceFile(input) && files.has(input)) {
          entries.add(input)
        }
        continue
      }
      const { tool, path } = CONFIG_COMMAND.exec(script.trim())?.groups ?? {}
      if (tool === undefined) {
        continue
      }
      const filename =
        path === undefined
          ? CONFIG_SUFFIXES.map((ext) => `${dir}${tool}.config.${ext}`).find((file) =>
              files.has(file),
            )
          : local(dir, path)
      if (filename === undefined) {
        continue
      }
      const bytes = files.get(filename)
      if (!bytes) {
        continue
      }
      const data = config(bytes)
      if (tool === 'tsup') {
        const entry = data.get('entry') ?? []
        const sources = entry[0] === '{' ? [...properties(entry).values()] : members(entry, '[')
        const paths = sources.map((item) => local(dir, literal(item) ?? ''))
        if (paths.length > 0 && paths.every((file) => sourceFile(file) && files.has(file))) {
          entries = new Set([...entries, ...paths])
          continue
        }
      } else {
        const output = properties(data.get('output'))
        const file = local(dir, literal(data.get('input')) ?? '')
        const target = local(dir, literal(output.get('file')) ?? '')
        const name = literal(output.get('name'))
        const replace = replacements(data.get('plugins'))
        if (
          sourceFile(file) &&
          files.has(file) &&
          sourceFile(target) &&
          target.endsWith('.js') &&
          literal(output.get('format')) === 'iife' &&
          (!output.has('name') || (name !== undefined && IDENTIFIER.test(name))) &&
          replace
        ) {
          browser.set(file, { output: target, name, replacements: replace })
          continue
        }
      }
      log?.(
        `Skipping ${filename}. Expected literal ${tool === 'tsup' ? 'tsup entries' : 'Rollup input and IIFE output'}.`,
      )
    }
  }
  return { entries, browser }
}
