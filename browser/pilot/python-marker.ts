// Keep unrecognized characters as tokens so invalid syntax cannot disappear.
const TOKEN = /'[^'\\\r\n]*'|"[^"\\\r\n]*"|\w+|===|[<>=!~]=|[^ \t]/gu
const QUOTED = /^['"]./u
const BOUND = /^(==|!=|~=|>=?|<=?)\s*(v?\d+(?:\.\d+)*(?:\.\*)?)$/iu
const RELEASE = /^v?(\d+(?:\.\d+)*)$/iu
const comparisons = new Map<string, (order: number) => boolean>([
  ['==', (order) => order === 0],
  ['!=', (order) => order !== 0],
  ['<', (order) => order < 0],
  ['<=', (order) => order <= 0],
  ['>', (order) => order > 0],
  ['>=', (order) => order >= 0],
])

export function versionBound(text: string): { operator: string; version: string } | undefined {
  const [, operator, version] = BOUND.exec(text.trim()) ?? []
  return operator === undefined || version === undefined ? undefined : { operator, version }
}

function release(text: string): number[] | undefined {
  const parts = RELEASE.exec(text)?.[1]?.split('.').map(Number)
  return parts?.every((part) => Number.isSafeInteger(part)) === true ? parts : undefined
}

export function compareVersion(left: string, operator: string, right: string): boolean | undefined {
  const wildcard = right.endsWith('.*')
  const a = release(left)
  const b = release(wildcard ? right.slice(0, -2) : right)
  if (!a || !b || (wildcard && operator !== '==' && operator !== '!=')) {
    return undefined
  }

  // PEP 440 pads releases with zeros. A wildcard stops at the last specified part.
  const length = wildcard ? b.length : Math.max(a.length, b.length)
  let order = 0
  for (let i = 0; i < length && order === 0; i += 1) {
    order = (a[i] ?? 0) - (b[i] ?? 0)
  }
  if (operator === '~=') {
    // ~=3.12.1 means >=3.12.1 and ==3.12.*
    return b.length < 2
      ? undefined
      : order >= 0 && b.slice(0, -1).every((part, i) => part === (a[i] ?? 0))
  }
  return comparisons.get(operator)?.(order)
}

function compare(
  first: string,
  operator: string,
  second: string,
  environment: ReadonlyMap<string, string>,
): boolean | undefined {
  const reversed = QUOTED.test(first)
  const field = reversed ? second : first
  const literal = reversed ? first : second
  const value = environment.get(field)
  if (value === undefined || !QUOTED.test(literal)) {
    return undefined
  }
  // An empty string would otherwise be a substring of every list of extras.
  if (field === 'extra' && operator !== '==' && operator !== '!=') {
    return undefined
  }
  const left = reversed ? literal.slice(1, -1) : value
  const right = reversed ? value : literal.slice(1, -1)
  if (operator === 'in' || operator === 'not in') {
    return operator === 'in' ? right.includes(left) : !right.includes(left)
  }
  if (operator === '===') {
    return left === right
  }
  if (field.endsWith('_version')) {
    return compareVersion(left.trim(), operator, right.trim())
  }
  if (operator === '==' || operator === '!=') {
    return operator === '==' ? left === right : left !== right
  }
  return undefined
}

/** Evaluate a PEP 508 marker for base dependencies on Linux x86_64 CPython. */
export function pythonMarker(marker: string, version: string): boolean | undefined {
  const minor = version.split('.').slice(0, 2).join('.')
  const full = version === minor ? `${version}.0` : version
  const environment = new Map([
    ['python_version', minor],
    ['python_full_version', full],
    ['implementation_version', full],
    ['implementation_name', 'cpython'],
    ['platform_python_implementation', 'CPython'],
    ['os_name', 'posix'],
    ['platform_system', 'Linux'],
    ['sys_platform', 'linux'],
    ['platform_machine', 'x86_64'],
    ['extra', ''],
  ])
  const tokens = marker.matchAll(TOKEN)
  function take(): string {
    return tokens.next().value?.[0] ?? ''
  }

  // Evaluate each group of AND terms before OR. Read every branch to catch
  // malformed or unsupported markers even if a previous term was conclusive.
  function expression(depth: number): boolean | undefined {
    if (depth > 64) {
      return undefined
    }
    let anyGroup = false
    let allTerms = true
    for (;;) {
      const first = take()
      let result
      if (first === '(') {
        result = expression(depth + 1)
      } else {
        const operator = take()
        if (operator === 'not' && take() !== 'in') {
          return undefined
        }
        result = compare(first, operator === 'not' ? 'not in' : operator, take(), environment)
      }
      if (result === undefined) {
        return undefined
      }
      allTerms &&= result
      const next = take()
      if (next === 'or') {
        anyGroup ||= allTerms
        allTerms = true
      } else if (next !== 'and') {
        return next === (depth === 0 ? '' : ')') ? anyGroup || allTerms : undefined
      }
    }
  }

  return expression(0)
}
