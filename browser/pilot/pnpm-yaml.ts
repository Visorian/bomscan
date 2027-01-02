/*
 * The YAML that pnpm writes: block mappings and sequences, flow collections on one line,
 * plain and quoted scalars, block scalars, explicit keys and comments. Anything else is an
 * error, because a misread platform or dependency would silently change the packages.
 */

export type Yaml = boolean | number | string | null | Yaml[] | { [key: string]: Yaml }

interface Line {
  indent: number
  text: string
}

const CONTROL = /(?![\t\n])\p{Cc}/u
const FINAL_BREAK = /\n$/u
const DOCUMENT = /^---[ \t]*$/u
const MARKER = /^(?:---|\.\.\.)(?:[ \t]|$)/u
const COMMENT = /^(?:$|#)/u
const BLANK = /^(?: +(?:#.*)?)?$/u
const INDENT = /^ */u
const TRAILING = / +$/u
const ITEM = /^-(?: |$)/u
const EXPLICIT = /^\?(?: |$)/u
const VALUE = /^:(?: |$)/u
const COLLECTION = /^[[{]/u
const SINGLE = /^'(?<text>(?:[^']|'')*)'/u
const DOUBLE = /^"(?<text>(?:[^"\\]|\\.)*)"/u
// These start other syntax. `-`, `?` and `:` do so only on their own.
const INDICATOR = /^(?:[,[\]{}#&*!|>'"%@`]|[-?:](?:[ ,[\]{}]|$))/u
const PLAIN = /^(?:(?! #|:(?: |$)).)+/u
const FLOW_PLAIN = /^(?:(?! #|:(?:[ ,[\]{}]|$))[^,[\]{}])+/u
const BLOCK_SCALAR = /^[|>]/u
const HEADER = /^(?<style>[|>])(?:(?<size>[1-9])(?<after>[-+]?)|(?<before>[-+]))?(?<rest>.*)$/u
const SPACE = /^[ \t]/u
const NUMBER = /^[-+]?(?:\.\d+|\d+(?:\.\d*)?)(?:e[-+]?\d+)?$/iu
// Versions of YAML disagree on these numbers.
const UNCLEAR = /^(?:[-+]?0(?:b[01_]+|o[0-7_]+|x[\da-f_]+|\d[\d_.]*)|[-+]?\.inf|\.nan)$/iu
const ESCAPE = /\\(?:x[\da-f]{2}|u[\da-f]{4}|U[\da-f]{8}|.)/giu
const ESCAPES = new Map([
  ['0', '\0'],
  ['a', '\u0007'],
  ['b', '\b'],
  ['t', '\t'],
  ['n', '\n'],
  ['v', '\v'],
  ['f', '\f'],
  ['r', '\r'],
  ['e', '\u001B'],
  [' ', ' '],
  ['"', '"'],
  ['/', '/'],
  ['\\', '\\'],
  ['N', '\u0085'],
  ['_', '\u00A0'],
  ['L', '\u2028'],
  ['P', '\u2029'],
])
const CONSTANTS = new Map([
  ...['null', 'Null', 'NULL', '~'].map((name) => [name, null] as const),
  ...['true', 'True', 'TRUE'].map((name) => [name, true] as const),
  ...['false', 'False', 'FALSE'].map((name) => [name, false] as const),
])

function dedent(text: string) {
  return text.replace(INDENT, '')
}

function unsupported(text: string): never {
  throw new Error(`Unsupported YAML in the pnpm lockfile: ${text.trim().slice(0, 80)}`)
}

function unescape(code: string) {
  return code.length > 2
    ? String.fromCodePoint(Number.parseInt(code.slice(2), 16))
    : (ESCAPES.get(code.slice(1)) ?? unsupported(code))
}

/** The scalar that the text starts with. Without quotes, `plain` is set and a value has a type. */
function scalar(text: string, pattern = PLAIN) {
  const quoted = SINGLE.exec(text) ?? DOUBLE.exec(text)
  if (quoted) {
    const inner = quoted.groups?.['text'] ?? ''
    const value = text.startsWith("'")
      ? inner.replaceAll("''", "'")
      : inner.replaceAll(ESCAPE, unescape)
    return { value, plain: false, rest: text.slice(quoted[0].length) }
  }
  const value = pattern.exec(text)?.[0].replace(TRAILING, '') ?? ''
  if (!value || value.includes('\t') || INDICATOR.test(text)) {
    return unsupported(text)
  }
  return { value, plain: true, rest: text.slice(value.length) }
}

function typed(text: string) {
  const constant = CONSTANTS.get(text)
  if (constant !== undefined) {
    return constant
  }
  if (UNCLEAR.test(text)) {
    return unsupported(text)
  }
  return NUMBER.test(text) ? Number(text) : text
}

function add(entries: Map<string, Yaml>, key: ReturnType<typeof scalar>, value: Yaml) {
  // A plain `<<` merges another mapping.
  if (entries.has(key.value) || (key.plain && key.value === '<<')) {
    unsupported(key.value)
  }
  entries.set(key.value, value)
}

function inline(text: string, pattern: RegExp): { value: Yaml; rest: string } {
  if (!COLLECTION.test(text)) {
    const { value, plain, rest } = scalar(text, pattern)
    return { value: plain ? typed(value) : value, rest }
  }
  const list = text.startsWith('[')
  const close = list ? ']' : '}'
  const items: Yaml[] = []
  const entries = new Map<string, Yaml>()
  let rest = dedent(text.slice(1))
  while (!rest.startsWith(close)) {
    const key = list ? undefined : scalar(rest, FLOW_PLAIN)
    if (key && !key.rest.startsWith(': ')) {
      unsupported(text)
    }
    const item = inline(key ? dedent(key.rest.slice(2)) : rest, FLOW_PLAIN)
    if (key) {
      add(entries, key, item.value)
    } else {
      items.push(item.value)
    }
    rest = dedent(item.rest)
    if (rest.startsWith(',')) {
      rest = dedent(rest.slice(1))
    } else if (!rest.startsWith(close)) {
      unsupported(text)
    }
  }
  return { value: list ? items : Object.fromEntries(entries), rest: rest.slice(1) }
}

/** A value on one line with an optional comment. */
export function inlineYaml(text: string): Yaml {
  const { value, rest } = inline(text, PLAIN)
  return BLANK.test(rest) ? value : unsupported(text)
}

function fold(lines: readonly string[]) {
  let text = ''
  let previous: string | undefined
  let empty = 0
  for (const line of lines) {
    if (line === '') {
      empty++
      continue
    }
    if (previous === undefined) {
      text = '\n'.repeat(empty)
    } else if (SPACE.test(line) || SPACE.test(previous)) {
      text += '\n'.repeat(empty + 1)
    } else {
      text += '\n'.repeat(empty) || ' '
    }
    text += line
    previous = line
    empty = 0
  }
  return text
}

function readDocument(lines: Line[]): Yaml | undefined {
  let at = 0
  function peek() {
    while (at < lines.length && COMMENT.test(lines[at]?.text ?? '')) {
      at++
    }
    return lines[at]
  }

  function blockScalar(header: string, parent: number) {
    const { style, size, after, before, rest = '' } = HEADER.exec(header)?.groups ?? {}
    if (!BLANK.test(rest)) {
      unsupported(header)
    }
    at++
    const found: Line[] = []
    for (let line = lines[at]; line && (line.text === '' || line.indent > parent);) {
      found.push(line)
      line = lines[++at]
    }
    const first = found.findIndex(({ text }) => text !== '')
    const indent = size === undefined ? (found[first]?.indent ?? Infinity) : parent + Number(size)
    if (
      found.some((line, i) =>
        line.text === '' ? i < first && line.indent > indent : line.indent < indent,
      )
    ) {
      unsupported(header)
    }
    const body = found.map((line) => ' '.repeat(Math.max(0, line.indent - indent)) + line.text)
    const end = body.findLastIndex((line) => line !== '') + 1
    const text = style === '|' ? body.slice(0, end).join('\n') : fold(body.slice(0, end))
    const chomp = after ?? before
    if (chomp === '+') {
      return text + '\n'.repeat(body.length - end + (end > 0 ? 1 : 0))
    }
    return chomp === '-' || end === 0 ? text : `${text}\n`
  }

  /** The value after a key or a dash, on the same line or below it. */
  function value(text: string, owner: number, list: boolean): Yaml {
    if (BLANK.test(text)) {
      at++
      const next = peek()
      const nested =
        next !== undefined &&
        (next.indent > owner || (list && next.indent === owner && ITEM.test(next.text)))
      return nested ? block() : null
    }
    const content = dedent(text)
    if (BLOCK_SCALAR.test(content)) {
      return blockScalar(content, owner)
    }
    at++
    return inlineYaml(content)
  }

  /** The value of a dash or an explicit key, where a collection can start on the same line. */
  function compact({ text, indent }: Line): Yaml {
    const content = dedent(text.slice(1))
    if (
      ITEM.test(content) ||
      EXPLICIT.test(content) ||
      (!COMMENT.test(content) &&
        !COLLECTION.test(content) &&
        !BLOCK_SCALAR.test(content) &&
        VALUE.test(scalar(content).rest))
    ) {
      lines[at] = { indent: indent + text.length - content.length, text: content }
      return block()
    }
    return value(text.slice(1), indent, false)
  }

  function block(): Yaml {
    const indent = lines[at]?.indent ?? 0
    const items: Yaml[] = []
    const entries = new Map<string, Yaml>()
    const list = ITEM.test(lines[at]?.text ?? '')
    for (let line = peek(); line && line.indent >= indent; line = peek()) {
      const { text } = line
      if (list && line.indent === indent && !ITEM.test(text)) {
        break
      }
      if (line.indent > indent || (!list && ITEM.test(text))) {
        unsupported(text)
      }
      if (list) {
        items.push(compact(line))
      } else if (EXPLICIT.test(text)) {
        const key = scalar(dedent(text.slice(1)))
        at++
        const next = peek()
        if (!BLANK.test(key.rest) || next?.indent !== indent || !VALUE.test(next.text)) {
          return unsupported(text)
        }
        add(entries, key, compact(next))
      } else {
        const key = scalar(text)
        if (!VALUE.test(key.rest)) {
          unsupported(text)
        }
        add(entries, key, value(key.rest.slice(1), indent, true))
      }
    }
    return list ? items : Object.fromEntries(entries)
  }

  if (!peek()) {
    return undefined
  }
  const document = block()
  const rest = peek()
  return rest ? unsupported(rest.text) : document
}

/** The documents of a pnpm lockfile. Throws for syntax that pnpm does not write. */
export function readYaml(text: string): Yaml[] {
  const unix = text.replaceAll('\r\n', '\n')
  const control = CONTROL.exec(unix)
  if (control) {
    unsupported(`a control character at ${String(control.index)}`)
  }
  const documents: Line[][] = [[]]
  for (const raw of unix.replace(FINAL_BREAK, '').split('\n')) {
    const content = dedent(raw)
    if (DOCUMENT.test(raw)) {
      documents.push([])
    } else if (MARKER.test(raw)) {
      unsupported(raw)
    } else {
      documents.at(-1)?.push({ indent: raw.length - content.length, text: content })
    }
  }
  return documents.map((lines) => readDocument(lines)).filter((document) => document !== undefined)
}
