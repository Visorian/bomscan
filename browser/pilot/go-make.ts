const words = /\s+/u
const name = /^\w[\w.-]*$/u
const path = /^(?:\.|(?:\.\/)?\w[\w.-]*(?:\/\w[\w.-]*)*)$/u
const variable = /\$\((\w+)\)|\$\{(\w+)\}/gu
const declaration = /^(export\s+)?(\w+)\s*([:+?!]?=)\s*(.*)$/u
const tags = /^\w+(?:,\w+)*$/u
const osFilter =
  /^\$\(if \$\(filter \$\(shell go env GOOS\),\s*(\w+)\),\s*([^,\s()]+),\s*([^,\s()]+)\)$/u
const conditional = /^ifn?(?:eq|def)\b/u
const include = /^(?:-?include|sinclude)\b/u
const assignment = /^(\w+)=(.+)$/u
const linker =
  /\s+-ldflags\s+(?:"\$\(\w+\)"|'(?:-[sw] )*-X "[\w./-]+=(?:\$\{\w+\}|\$\(\w+\))"')(?=\s)/u
const silent = /^@/u
const logLine = /^echo [\w.-]+: (?:\$\(\w+\)|\$\{\w+\})$/u
const quotes = /^"([^"]+)"$|^'([^']+)'$/u
const rule = /^[\w.-]+:\s*(?:\$\(\w+\)|(\w[\w.-]*))?$/u
const trailingSlash = /\/$/u
const environment = new Map([
  ['GOOS', 'linux'],
  ['GOARCH', 'amd64'],
  ['CGO_ENABLED', '0'],
  ['GO111MODULE', 'on'],
])

// Read one literal rule. Repeated, grouped and inline recipes are ambiguous.
function recipe(
  lines: string[],
  target: string,
): { commands: string[]; prerequisite: string } | undefined {
  let active = false
  let found = false
  let prerequisite = ''
  let depth = 0
  const commands: string[] = []
  for (const line of lines) {
    const text = line.trim()
    if (!text || text.startsWith('#')) {
      continue
    }
    if (line.startsWith('\t')) {
      const command = text.replace(silent, '')
      if (active && !logLine.test(command)) {
        commands.push(command)
      }
      continue
    }
    if (include.test(text) || (active && conditional.test(text))) {
      return undefined
    }
    if (conditional.test(text)) {
      depth++
    } else if (text === 'endif') {
      depth--
    }
    const colon = text.indexOf(':')
    active = colon > 0 && text.slice(0, colon).trim().split(words).includes(target)
    if (active) {
      const match = rule.exec(text)
      if (depth !== 0 || found || !match) {
        return undefined
      }
      prerequisite = match[1] ?? ''
      found = true
    }
  }
  return { commands, prerequisite }
}

// A cleanup prerequisite is a no-op only if all named paths are absent.
function harmlessCleanup(
  lines: string[],
  target: string,
  sources?: ReadonlyMap<string, Uint8Array>,
) {
  const cleanup = recipe(lines, target)
  if (!sources || !cleanup || cleanup.prerequisite || cleanup.commands.length !== 1) {
    return false
  }
  const [command, options, ...paths] = (cleanup.commands[0] ?? '').split(words)
  return (
    command === 'rm' &&
    options === '-rf' &&
    paths.length > 0 &&
    paths.every((raw) => {
      const dir = raw.replace(trailingSlash, '')
      if (!path.test(dir) || dir.startsWith('.')) {
        return false
      }
      for (const file of sources.keys()) {
        if (file === dir || file.startsWith(`${dir}/`)) {
          return false
        }
      }
      return true
    })
  )
}

// Match the exact GOOS selector syntactically. The pilot always builds for Linux.
function linuxValue(raw: string) {
  const match = osFilter.exec(raw)
  if (!match) {
    return raw
  }
  const [, os, yes = '', no = ''] = match
  if (!path.test(yes) || !path.test(no)) {
    return '$'
  }
  return os === 'linux' ? yes : no
}

/** Recover only the Go package selection. No Make or shell expressions run. */
export function makeGoBuild(
  source: string,
  target: string,
  expected = target,
  sources?: ReadonlyMap<string, Uint8Array>,
): string[] | undefined {
  if (!name.test(target) || !path.test(expected) || expected === '.') {
    return undefined
  }
  const lines = source.split('\n')
  const values = new Map<string, string>()
  const exported = new Set<string>()
  let depth = 0
  for (const line of lines) {
    if (conditional.test(line)) {
      depth++
    } else if (line.trim() === 'endif') {
      depth--
    }
    const [, prefix, key = '', operator, raw = ''] = declaration.exec(line) ?? []
    if (key) {
      const value = linuxValue(raw)
      const literal = depth === 0 && (operator === '?=' || operator === ':=' || operator === '=')
      values.set(
        key,
        literal && (path.test(value) || tags.test(value)) && !values.has(key) ? value : '$',
      )
      if (prefix !== undefined && (key.startsWith('GO') || key.startsWith('CGO_'))) {
        exported.add(key)
      }
    }
  }
  for (const key of exported) {
    if (!environment.has(key) || environment.get(key) !== values.get(key)) {
      return undefined
    }
  }
  let current = target
  function expand(arg: string) {
    return arg
      .replace(quotes, '$1$2')
      .replaceAll('$@', current)
      .replaceAll(
        variable,
        (_, key: string | undefined, brace: string | undefined) =>
          values.get(key ?? brace ?? '') ?? '$',
      )
  }
  // Allow one recursive invocation with literal output bindings, e.g.
  // DIR=. BIN=$@ $(MAKE) build. A second delegation or cycle stops inference.
  for (let delegation = 0; delegation < 2; delegation++) {
    const step = recipe(lines, current)
    if (!step || (step.prerequisite && !harmlessCleanup(lines, step.prerequisite, sources))) {
      return undefined
    }
    const { commands } = step
    const command = commands.pop() ?? ''
    if (!command || commands.length > 1) {
      return undefined
    }
    const [setup = ''] = commands
    if (setup && (!setup.startsWith('mkdir -p ') || !path.test(expand(setup.slice(9))))) {
      return undefined
    }
    // With -trimpath, Go omits -ldflags from build info. Never resolve a
    // linker variable that may contain shell commands or dynamic values.
    const stripped = command.replace(linker, '')
    const args = stripped.split(words)
    const bindings = new Map<string, string>()
    while (args[0]?.includes('=') === true) {
      const [, key = '', raw = ''] = assignment.exec(args.shift() ?? '') ?? []
      const value = expand(raw)
      if (!key || bindings.has(key) || !path.test(value)) {
        return undefined
      }
      bindings.set(key, value)
    }
    const [program, action = ''] = args.splice(0, 2)
    if (program === '$(MAKE)' && name.test(action) && args.length === 0) {
      for (const [key, value] of bindings) {
        values.set(key, value)
      }
      current = action
      continue
    }
    if (
      program !== 'go' ||
      action !== 'build' ||
      (!bindings.has('CGO_ENABLED') && !exported.has('CGO_ENABLED')) ||
      [...bindings].some(([key, value]) => environment.get(key) !== value)
    ) {
      return undefined
    }
    const pkg = expand(args.pop() ?? '')
    const output = expand(args.pop() ?? '')
    const tagIndex = args.findIndex((flag) => flag.startsWith('-tags='))
    if (tagIndex !== -1) {
      const list = expand((args[tagIndex] ?? '').slice(6))
      if (!tags.test(list)) {
        return undefined
      }
      args[tagIndex] = `-tags=${list}`
    }
    if (
      !path.test(pkg) ||
      (output !== expected && output !== `./${expected}`) ||
      args.pop() !== '-o' ||
      (stripped !== command && !args.includes('-trimpath')) ||
      new Set(args).size !== args.length ||
      args.some(
        (flag, index) => index !== tagIndex && flag !== '-trimpath' && flag !== '-mod=readonly',
      )
    ) {
      return undefined
    }
    return ['build', ...args, '-o', output, pkg]
  }
  return undefined
}
