import { expect, it } from 'vitest'

import { compareVersions, isVersion, parseRange, RangeSyntaxError } from './version-range.ts'

/** Each range with versions it holds for and versions it doesn't, as the module header documents. */
const cases: readonly (readonly [range: string, holds: string[], fails: string[]])[] = [
  ['>=1.2.0 <1.4.0', ['1.2.0', '1.3.9', 'v1.3.0'], ['1.1.9', '1.4.0']],
  ['>= 1.2.0, < 1.4.0', ['1.2.0'], ['1.4.0']],
  ['=2.0.0', ['2.0.0', '2.0.0+build.5'], ['2.0.1']],
  ['2.0.0', ['2.0'], ['2.0.1']],
  ['<1.0.0 || >=3.0.0', ['0.9.0', '3.0.0'], ['1.0.0', '2.9.9']],
  ['^1.2.3', ['1.2.3', '1.9.0', '1.9.0-beta.1'], ['1.2.2', '2.0.0', '2.0.0-0', '2.0.0-rc.1']],
  ['^0.2.3', ['0.2.3', '0.2.9'], ['0.3.0']],
  ['^0.0.3', ['0.0.3'], ['0.0.4']],
  ['^0.0', ['0.0.9'], ['0.1.0']],
  ['^1', ['1.0.0', '1.99.0'], ['2.0.0']],
  ['~1.2.3', ['1.2.3', '1.2.9'], ['1.3.0']],
  ['~1', ['1.9.0'], ['2.0.0']],
  ['*', ['0.0.1', '9.9.9'], []],
  // Prereleases order before their release.
  ['<1.0.0', ['1.0.0-rc.1', '1.0.0-alpha'], ['1.0.0']],
  ['>1.0.0-alpha.2', ['1.0.0-alpha.10', '1.0.0-beta'], ['1.0.0-alpha.1']],
]

it('applies the documented range syntax', () => {
  for (const [range, holds, fails] of cases) {
    const test = parseRange(range)
    expect(holds.map((version) => [range, version, test(version)])).toStrictEqual(
      holds.map((version) => [range, version, true]),
    )
    expect(fails.map((version) => [range, version, test(version)])).toStrictEqual(
      fails.map((version) => [range, version, false]),
    )
  }
  // A version the range can't order is unknown, not outside it.
  expect(parseRange('>=1.0.0')('2026e-r0')).toBeNull()
  expect(compareVersions('1.10.0', '1.9.0')).toBeGreaterThan(0)
})

it('refuses other syntax with a RangeSyntaxError', () => {
  const refused = ['~>1.2', '[1.0,2.0)', '1.0.0 - 2.0.0', '1.x', '>=', '||', 'latest']
  const errors = refused.map((range) => {
    try {
      parseRange(range)
      return null
    } catch (error) {
      return error instanceof RangeSyntaxError ? range : error
    }
  })
  expect(errors).toStrictEqual(refused)
})

it('tells a version from a range', () => {
  expect(
    ['1.2.3', 'v1.2.3', '2026e-r0', '1:2.36-9+deb12u4', '3.0.4'].map((value) => isVersion(value)),
  ).toStrictEqual([true, true, true, true, true])
  expect(['^1.2', '>=1', '1 || 2', '*', '~1.2.3'].map((value) => isVersion(value))).toStrictEqual([
    false,
    false,
    false,
    false,
    false,
  ])
})
