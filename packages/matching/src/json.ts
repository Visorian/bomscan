/*
 * Parsing for JSON from GitHub, the engine, the database and bomscan's own API. Values come in as
 * unknown and leave as the typed fields a caller reads, so a changed shape fails here instead of
 * deeper in the app. A message says what was expected and what was found, never the value itself;
 * a caller that must say where the value came from wraps the error.
 */

const choiceList = new Intl.ListFormat('en', { type: 'disjunction' })

/** What a value is, for a message: its kind, not its content. */
function found(value: unknown): string {
  if (value === null || value === undefined) {
    return String(value)
  }
  if (Array.isArray(value)) {
    return 'an array'
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    return String(value)
  }
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`
}

/** The fields of a JSON object by name. */
export function fields(value: unknown): ReadonlyMap<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new TypeError(`Expected an object, found ${found(value)}.`)
  }
  return new Map(Object.entries(value))
}

export function array(value: unknown): unknown[] {
  if (!Array.isArray(value)) {
    throw new TypeError(`Expected an array, found ${found(value)}.`)
  }
  return value
}

export function string(value: unknown): string {
  if (typeof value !== 'string') {
    throw new TypeError(`Expected a string, found ${found(value)}.`)
  }
  return value
}

export function boolean(value: unknown): boolean {
  if (typeof value !== 'boolean') {
    throw new TypeError(`Expected a boolean, found ${found(value)}.`)
  }
  return value
}

export function number(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new TypeError(`Expected a finite number, found ${found(value)}.`)
  }
  return value
}

export function timestamp(value: unknown): number {
  const result = Date.parse(string(value))
  if (!Number.isFinite(result)) {
    throw new TypeError('Expected a timestamp, found a string that is not one.')
  }
  return result
}

/** One of the given strings. */
export function oneOf<const Choice extends string>(
  value: unknown,
  choices: readonly Choice[],
): Choice {
  const choice = choices.find((entry) => entry === value)
  if (choice === undefined) {
    const kind = typeof value === 'string' ? 'another string' : found(value)
    throw new TypeError(`Expected ${choiceList.format(choices)}, found ${kind}.`)
  }
  return choice
}

/** Null for null or a missing value, else what `read` makes of the value. */
export function optional<Value>(value: unknown, read: (entry: unknown) => Value): Value | null {
  return value === null || value === undefined ? null : read(value)
}

/** Null for null, else what `read` makes of the value, so a missing value fails in `read`. */
export function nullable<Value>(value: unknown, read: (entry: unknown) => Value): Value | null {
  return value === null ? null : read(value)
}

export function parse(value: string): unknown {
  const result: unknown = JSON.parse(value)
  return result
}
