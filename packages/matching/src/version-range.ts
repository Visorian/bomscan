/*
 * Package search uses SemVer 2.0 ordering and supports npm's caret and tilde ranges.
 * bomscan applies these rules only to npm, Go and crates.io versions.
 *
 * A range is one or more comparator sets joined by `||`, any of which may hold. A set is one or more
 * comparators joined by spaces or commas, all of which must hold. A comparator is a version with an
 * optional operator: `<`, `<=`, `>`, `>=`, `=`, `^` or `~`; `*` matches every version. `^1.2.3`
 * means `>=1.2.3 <2.0.0` (`^0.2.3` means `>=0.2.3 <0.3.0`), and `~1.2.3` means `>=1.2.3 <1.3.0`.
 * Versions may leave out trailing parts, which count as 0. Prereleases order before their release
 * and match a comparator like any other version, unlike npm, which leaves them out of most ranges.
 * Anything else, such as hyphen ranges, `x` placeholders or other ecosystems' syntax like Ruby's
 * `~>` or Maven's `[1.0,2.0)`, is refused with a RangeSyntaxError.
 */
interface Version {
  readonly parts: readonly number[]
  readonly prerelease: readonly string[]
}

const VERSION = /^v?\d+(?:\.\d+)*(?:-[\da-z][\da-z.-]*)?(?:\+[\da-z.-]+)?$/iu
const COMPARATOR = /^(?<operator><=|>=|<|>|=|\^|~)?(?<bound>.+)$/u
const JOINED_OPERATOR = /(?<operator><=|>=|<|>|=|\^|~)\s+/gu
const SEPARATORS = /[\s,]+/u
const LEADING_V = /^v/iu
const RANGE_CHARACTERS = /[\s<>=^~*|,]/u

/** A range the search can't read: its syntax isn't one this module supports. */
class RangeSyntaxError extends Error {
  public constructor(range: string, part: string) {
    super(
      `"${range}" is not a supported range: "${part}" is not a version with one of the operators <, <=, >, >=, =, ^ or ~.`,
    )
    this.name = 'RangeSyntaxError'
  }
}

function parseVersion(value: string): Version | null {
  const text = value.trim()
  if (!VERSION.test(text)) {
    return null
  }
  const plain = text.replace(LEADING_V, '')
  const plus = plain.indexOf('+')
  const [core = '', ...rest] = (plus === -1 ? plain : plain.slice(0, plus)).split('-')
  const prerelease = rest.join('-')
  return {
    parts: core.split('.').map(Number),
    prerelease: prerelease === '' ? [] : prerelease.split('.'),
  }
}

function compareIdentifiers(left: string, right: string): number {
  const [a, b] = [Number(left), Number(right)]
  if (Number.isInteger(a) && Number.isInteger(b)) {
    return a - b
  }
  if (Number.isInteger(a) !== Number.isInteger(b)) {
    return Number.isInteger(a) ? -1 : 1
  }
  return left.localeCompare(right)
}

function comparePrerelease(left: readonly string[], right: readonly string[]): number {
  if (left.length === 0 || right.length === 0) {
    return right.length - left.length
  }
  for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
    const order = compareIdentifiers(left[index] ?? '', right[index] ?? '')
    if (order !== 0) {
      return order
    }
  }
  return left.length - right.length
}

function compareParsed(a: Version, b: Version): number {
  for (let index = 0; index < Math.max(a.parts.length, b.parts.length); index += 1) {
    const order = (a.parts[index] ?? 0) - (b.parts[index] ?? 0)
    if (order !== 0) {
      return order
    }
  }
  return comparePrerelease(a.prerelease, b.prerelease)
}

/** Negative when `left` comes first, positive when `right` does; null when either is no version. */
function compareVersions(left: string, right: string): number | null {
  const [a, b] = [parseVersion(left), parseVersion(right)]
  return a === null || b === null ? null : compareParsed(a, b)
}

type Check = (version: Version) => boolean

const holds: Readonly<Record<string, (order: number) => boolean>> = {
  '<': (order) => order < 0,
  '<=': (order) => order <= 0,
  '=': (order) => order === 0,
  '>': (order) => order > 0,
  '>=': (order) => order >= 0,
}

/** The first version a caret or tilde range excludes: the next release of the part it keeps. */
function ceiling(bound: Version, operator: '^' | '~'): Version {
  const parts = [bound.parts[0] ?? 0, bound.parts[1] ?? 0, bound.parts[2] ?? 0]
  let kept = 0
  if (operator === '~') {
    kept = bound.parts.length > 1 ? 1 : 0
  } else {
    const significant = parts.findIndex((part) => part !== 0)
    // ^0.0 and ^0 keep only what they name, as npm reads them.
    kept = significant === -1 ? Math.max(0, bound.parts.length - 1) : significant
    kept = Math.min(kept, bound.parts.length - 1)
  }
  return {
    parts: parts.map((part, index) => {
      if (index < kept) {
        return part
      }
      return index === kept ? part + 1 : 0
    }),
    // The ceiling's lowest prerelease, so prereleases of the next release stay out.
    prerelease: ['0'],
  }
}

function comparatorCheck(range: string, part: string): Check {
  if (part === '*') {
    return () => true
  }
  const { operator = '=', bound = '' } = COMPARATOR.exec(part)?.groups ?? {}
  const version = parseVersion(bound)
  if (version === null) {
    throw new RangeSyntaxError(range, part)
  }
  if (operator === '^' || operator === '~') {
    const top = ceiling(version, operator)
    return (candidate) =>
      compareParsed(candidate, version) >= 0 && compareParsed(candidate, top) < 0
  }
  const test = holds[operator]
  if (test === undefined) {
    throw new RangeSyntaxError(range, part)
  }
  return (candidate) => test(compareParsed(candidate, version))
}

/** Reads a range once, so it can be tested against many versions; throws a RangeSyntaxError. */
function parseRange(range: string): (version: string) => boolean | null {
  const sets = range.split('||').map((set) => {
    const parts = set.trim().replaceAll(JOINED_OPERATOR, '$<operator>').split(SEPARATORS)
    const comparators = parts.filter((part) => part !== '')
    if (comparators.length === 0) {
      throw new RangeSyntaxError(range, set.trim())
    }
    return comparators.map((part) => comparatorCheck(range, part))
  })
  return (value) => {
    const version = parseVersion(value)
    return version === null ? null : sets.some((checks) => checks.every((check) => check(version)))
  }
}

/** Whether a text is one version rather than a range: then the search compares it exactly. */
function isVersion(value: string): boolean {
  return parseVersion(value) !== null || !RANGE_CHARACTERS.test(value)
}

export { compareVersions, isVersion, parseRange, RangeSyntaxError }
