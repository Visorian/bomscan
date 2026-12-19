const words = /\s+/u
const name = /^\w[\w.-]*$/u
const path = /^(?:\.|(?:\.\/)?\w[\w.-]*(?:\/\w[\w.-]*)*)$/u
const variable = /\$\((\w+)\)/gu
const declaration = /^(\w+)\s*([:+?!]?=)\s*(.*)$/u
const conditional = /^ifn?(?:eq|def)\b/u
const include = /^(?:-?include|sinclude)\b/u
const assignment = /^(\w+)=(.+)$/u
const linker = /^"\$\(\w+\)"$/u
const silent = /^@/u
const quotes = /^"([^"]+)"$/u
const rule = /^[\w.-]+:\s*(?:\$\(\w+\))?$/u
const environment = new Map([
  ['GOOS', 'linux'],
  ['GOARCH', 'amd64'],
  ['CGO_ENABLED', '0'],
])

// Read one literal rule. Repeated, grouped and inline recipes are ambiguous.
function recipe(lines: string[], target: string): string[] | undefined {
  let active = false
  let found = false
  let depth = 0
  const commands: string[] = []
  for (const line of lines) {
    const text = line.trim()
    if (!text || text.startsWith('#')) {
      continue
    }
    if (line.startsWith('\t')) {
      if (active) {
        commands.push(text.replace(silent, ''))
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
      if (depth !== 0 || found || !rule.test(text)) {
        return undefined
      }
      found = true
    }
  }
  return commands
}

/** Recover only the Go package selection. No Make or shell expressions run. */
export function makeGoBuild(source: string, target: string): string[] | undefined {
  if (!name.test(target)) {
    return undefined
  }
  const lines = source.split('\n')
  const values = new Map<string, string>()
  for (const line of lines) {
    const [, key = '', operator, value = ''] = declaration.exec(line) ?? []
    if (key) {
      values.set(key, operator === '?=' && path.test(value) && !values.has(key) ? value : '$')
    }
  }
  let current = target
  function expand(arg: string) {
    return arg
      .replace(quotes, '$1')
      .replaceAll('$@', current)
      .replaceAll(variable, (_, key: string) => values.get(key) ?? '$')
  }
  // Allow one recursive invocation with literal output bindings, e.g.
  // DIR=. BIN=$@ $(MAKE) build. A second delegation or cycle stops inference.
  for (let depth = 0; depth < 2; depth++) {
    const commands = recipe(lines, current)
    const command = commands?.pop() ?? ''
    if (!commands || !command || commands.length > 1) {
      return undefined
    }
    const [setup = ''] = commands
    if (setup && (!setup.startsWith('mkdir -p ') || !path.test(expand(setup.slice(9))))) {
      return undefined
    }
    const args = command.split(words)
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
      !bindings.has('CGO_ENABLED') ||
      [...bindings].some(([key, value]) => environment.get(key) !== value)
    ) {
      return undefined
    }
    // With -trimpath, Go omits -ldflags from build info. Never resolve a
    // linker variable that may contain shell commands or dynamic values.
    const flags = args.indexOf('-ldflags')
    if (flags !== -1 && linker.test(args[flags + 1] ?? '')) {
      args.splice(flags, 2)
    }
    const pkg = args.pop() ?? ''
    const output = expand(args.pop() ?? '')
    if (
      !path.test(pkg) ||
      (output !== target && output !== `./${target}`) ||
      args.pop() !== '-o' ||
      !args.includes('-trimpath') ||
      new Set(args).size !== args.length ||
      args.some((flag) => flag !== '-trimpath' && flag !== '-mod=readonly')
    ) {
      return undefined
    }
    return ['build', ...args, '-o', output, pkg]
  }
  return undefined
}
