const words = /\s+/u
const name = /^\w[\w.-]*$/u
const path = /^(?:\.|(?:\.\/)?\w[\w.-]*(?:\/\w[\w.-]*)*)$/u
const variable = /\$\((\w+)\)|\$\{(\w+)\}/gu
const declaration = /^[ ]*(export\s+)?(\w+)\s*([:+?!]?=)\s*(.*)$/u
const tags = /^\w+(?:,\w+)*$/u
const osFilter =
  /^\$\(if \$\(filter \$\(shell go env GOOS\),\s*(\w+)\),\s*([^,\s()]+),\s*([^,\s()]+)\)$/u
const conditional = /^ifn?(?:eq|def)\b/u
const unsupportedAssignment = /^[ ]*(?:override|private|undefine|unexport)\s/u
const include = /^(?:-?include|sinclude)\b/u
const assignment = /^(\w+)=(.+)$/u
const linker =
  /\s+-ldflags\s+(?:"\$\(\w+\)"|'(?:-[sw] )*-X "[\w./-]+=(?:\$\{\w+\}|\$\(\w+\))"')(?=\s)/u
const silent = /^@/u
const logLine = /^echo [\w.-]+: (?:\$\(\w+\)|\$\{\w+\})$/u
const quotes = /^"([^"]+)"$|^'([^']+)'$/u
const rule = /^[\w.-]+:\s*(?:\$\(\w+\)|(\w[\w.-]*))?$/u
const trailingSlash = /\/$/u
const moduleRoot = /^module\s+([^\s]+)\s*$/mu
const majorSuffix = /\/v(?:[2-9]|[1-9]\d+)$/u
const goal = /^\s*[^.#\s][^=:#]*:(?!=)/u
const overrides = /^\s*(?:override\s+|export\s+)?(?:\.DEFAULT_GOAL|BUILD_ARGS|GOTAGS)\s*[:+?!]?=/mu
const windowsOnly = /^ifeq \(\$\(GO_OS\),windows\)\n(?:\t[^\n]*\n)+endif$/gmu
const conditionalTags =
  /^ifdef GOTAGS\nBUILDTAGS=-tags "\$\(GOTAGS\)"\n(?:LINTTAGS=--build-tags "\$\(GOTAGS\)"\n)?endif$/mu
const osDeclaration = /^GO_OS\s*:=\s*\$\(shell go env GOOS\)$/mu
const linkAssignment = /^--?ldflags "([^"]+)"$/u
const linkSymbol = /^[\w./${}()-]+=[\w./${}()-]+$/u
const linkReference = / (?:\$\(LDFLAGS\)|\$\{LDFLAGS\})(?= |$)/u
const separateTags = / -tags "((?:\$\(\w+\) ?)+)"(?= |$)/u
const tagGroup = /^\w+(?: +\w+)*$/u
const inlineLink = / --?ldflags[= ]"([^"]+)"(?= |$)/u
const reference = /\$\((\w+)\)|\$\{(\w+)\}/u
const bareVariable = /^\$(?:\((\w+)\)|\{(\w+)\})$/u
const lineContinuation = /\\\r?\n[ \t]*/gu
const rootOutput = / -o [\w./-]+$/u
const defaultArgs = /(?: -v)?(?: \$\(BUILDTAGS\))?(?: \$\(BUILD_ARGS\))?$/u

const overrideFlags = /^\s*(?:export |override )?(?:BUILDTAGS|GOFLAGS|GO_OS)\s*[:+?!]?=/mu
const environment = new Map([
  ['GOOS', 'linux'],
  ['GOARCH', 'amd64'],
  ['CGO_ENABLED', '0'],
  ['GO111MODULE', 'on'],
])

// These flags affect linker metadata without changing package selection.
function linkerOnly(value: string) {
  const tokens = value.split(words)
  for (let i = 0; i < tokens.length; i++) {
    const flag = tokens[i]
    if (flag === '-s' || flag === '-w') {
      continue
    }
    if (flag !== '-X' || !linkSymbol.test(tokens[i + 1] ?? '')) {
      return false
    }
    i++
  }
  return true
}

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
    const comment = text.indexOf('#')
    const header = comment === -1 ? text : text.slice(0, comment).trimEnd()
    const colon = header.indexOf(':')
    active = colon > 0 && header.slice(0, colon).trim().split(words).includes(target)
    if (active) {
      const match = rule.exec(header)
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
  useDefault = false,
): string[] | undefined {
  if (!name.test(target) || !path.test(expected) || expected === '.') {
    return undefined
  }
  const rootCommand = useDefault ? defaultBuild(source, target, expected, sources) : undefined
  if (useDefault && rootCommand === undefined) {
    return undefined
  }
  const lines = source.replaceAll(lineContinuation, ' ').split('\n')
  let validatedLink = false
  const values = new Map<string, string>()
  const references = new Map<string, string>()
  const exported = new Set<string>()
  let depth = 0
  for (const line of lines) {
    if (unsupportedAssignment.test(line)) {
      return undefined
    }
    if (conditional.test(line)) {
      depth++
    } else if (line.trim() === 'endif') {
      depth--
    }
    const [, prefix, key = '', operator, raw = ''] = declaration.exec(line) ?? []
    if (key) {
      // A variable inherited from Docker stays exported if Make reassigns it.
      if (useDefault && key === 'CGO_ENABLED') {
        return undefined
      }
      const trimmed = raw.trim()
      const value = linuxValue(trimmed)
      if (key === 'LDFLAGS') {
        validatedLink =
          !values.has(key) &&
          depth === 0 &&
          (operator === '=' || operator === ':=') &&
          linkerOnly(linkAssignment.exec(trimmed)?.[1] ?? '')
      }
      const literal = depth === 0 && (operator === '?=' || operator === ':=' || operator === '=')
      // Only expand a reference to a literal. Recursive expansion and
      // immediate assignments with references need Make's evaluation rules.
      if (literal && !values.has(key)) {
        if (reference.test(value) && operator !== ':=') {
          references.set(key, value)
        }
        values.set(
          key,
          value === '' || path.test(value) || tags.test(value) || tagGroup.test(value)
            ? value
            : '$',
        )
      } else {
        references.delete(key)
        values.set(key, '$')
      }
      if (environment.has(key) && environment.get(key) !== values.get(key)) {
        return undefined
      }
      if (prefix !== undefined && (key.startsWith('GO') || key.startsWith('CGO_'))) {
        exported.add(key)
      }
    }
  }
  for (const [key, raw] of references) {
    const match = reference.exec(raw)
    const ref = match?.[1] ?? match?.[2] ?? ''
    if (!match || references.has(ref)) {
      continue
    }
    const value = raw.replace(match[0], values.get(ref) ?? '$')
    if (path.test(value) || tags.test(value) || tagGroup.test(value)) {
      values.set(key, value)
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
    const step =
      rootCommand === undefined
        ? recipe(lines, current)
        : { commands: [rootCommand], prerequisite: '' }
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
    // Strip known linker-only settings without expanding Make expressions.
    // Unknown linker variables are allowed only with -trimpath, which
    // excludes their values from Go build information.
    const selected = (validatedLink ? command.replace(linkReference, '') : command)
      .replace(inlineLink, (full: string, value: string) => (linkerOnly(value) ? '' : full))
      .replace(separateTags, (_, raw: string) => {
        const list = expand(raw)
        return tagGroup.test(list) ? ` -tags=${list.split(words).join(',')}` : ' -tags=$'
      })
      .replace(' --trimpath ', ' -trimpath ')
      .replace(' --installsuffix cgo ', ' ')
    const stripped = selected.replace(linker, '')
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
      // A child Make reads its own environment before evaluating ?= and
      // any expressions referring to those variables.
      for (const [key, raw] of references) {
        const match = reference.exec(raw)
        if (bindings.has(match?.[1] ?? match?.[2] ?? '')) {
          values.set(key, '$')
        }
      }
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
    for (let i = args.length - 1; i >= 0; i--) {
      const ref = bareVariable.exec(args[i] ?? '')
      const varName = ref?.[1] ?? ref?.[2]
      if (varName !== undefined && values.get(varName) === '' && args[i - 1] !== '-o') {
        args.splice(i, 1)
      }
    }
    const pkg = rootOutput.test(stripped) ? '.' : expand(args.pop() ?? '')
    const suffix = args.at(-1)?.startsWith('-tags=') === true ? args.pop() : undefined
    const output = expand(args.pop() ?? '')
    if (args.pop() !== '-o') {
      return undefined
    }
    if (suffix !== undefined) {
      args.push(suffix)
    }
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
      (stripped !== selected && !args.includes('-trimpath')) ||
      new Set(args).size !== args.length ||
      args.some(
        (flag, index) =>
          index !== tagIndex &&
          flag !== '-trimpath' &&
          flag !== '-mod=readonly' &&
          flag !== '-a' &&
          flag !== '-v',
      )
    ) {
      return undefined
    }
    return ['build', ...args.filter((flag) => flag !== '-a' && flag !== '-v'), '-o', output, pkg]
  }
  return undefined
}

// A plain make invocation selects the first ordinary rule. Verify the module
// name because go build without -o derives the output from the import path.
function defaultBuild(
  source: string,
  target: string,
  expected: string,
  sources?: ReadonlyMap<string, Uint8Array>,
): string | undefined {
  const mod = sources?.get('go.mod')
  const root =
    mod &&
    moduleRoot.exec(new TextDecoder().decode(mod))?.[1]?.replace(majorSuffix, '').split('/').at(-1)
  if (root !== target || expected !== target || overrides.test(source)) {
    return undefined
  }
  const lines = source.split('\n')
  if (lines.find((line) => goal.test(line)) !== `${target}:`) {
    return undefined
  }
  const linux = osDeclaration.test(source)
    ? source.replace(osDeclaration, '').replaceAll(windowsOnly, '')
    : source
  if (overrideFlags.test(linux.replace(conditionalTags, ''))) {
    return undefined
  }
  const step = recipe(linux.split('\n'), target)
  if (!step || step.prerequisite) {
    return undefined
  }
  const [build, ...after] = step.commands
  // Installing a copy under GOPATH/bin leaves the original output in place.
  const exe = `${target}\`go env GOEXE\``
  const bin = '`go env GOPATH`/bin/'
  const commands = [
    `mkdir -p ${bin}`,
    `cp -av ${exe} ${bin}${exe}.new`,
    `mv -v ${bin}${exe}.new ${bin}${exe}`,
  ]
  if (
    build === undefined ||
    (after.length > 0 &&
      (after.length !== commands.length || after.some((line, i) => line !== commands[i])))
  ) {
    return undefined
  }
  return `CGO_ENABLED=0 ${build.replace(defaultArgs, '')} -o ${target} .`
}
