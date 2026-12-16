import { expect, it } from 'vitest'

import { isRelease, shortVersion, unreleasedName } from './releases.ts'

it('treats Go pseudo-versions and pre-releases as unreleased and keeps build metadata released', () => {
  const released = [
    ['0.56.0', 'Go'],
    ['v28.5.1+incompatible', 'Go'],
    ['4.17.21', 'npm'],
    ['1.37.0-r20', 'Alpine:v3.22'],
    ['2.0.0.post1', 'PyPI'],
    ['5.3.0.RELEASE', 'Maven'],
    ['7.1.3', 'RubyGems'],
  ] as const
  const unreleased = [
    ['0.58.1-0.20261009181718-2f1f834330b2', 'Go'],
    ['v0.0.0-20251030091458-49b1c1e932ae', 'Go'],
    ['1.84.0-dev.0.20260825144003-d5a41119e0e3', 'Go'],
    ['8.0.0-rc.6', 'npm'],
    ['3.0.0-alpha.3', 'crates.io'],
    ['2.0.0rc1', 'PyPI'],
    ['1.0.dev3', 'PyPI'],
    ['6.0.0-M1', 'Maven'],
    ['2.1.0-SNAPSHOT', 'Maven'],
    ['7.1.0.beta1', 'RubyGems'],
  ] as const
  expect(released.filter(([version, ecosystem]) => !isRelease(version, ecosystem))).toStrictEqual(
    [],
  )
  expect(unreleased.filter(([version, ecosystem]) => isRelease(version, ecosystem))).toStrictEqual(
    [],
  )
})

it('names an unreleased fix by its short commit and shortens long pseudo-versions to one line', () => {
  expect(unreleasedName('0.58.1-0.20261009181718-2f1f834330b2')).toBe('commit 2f1f834')
  expect(unreleasedName('8.0.0-rc.6')).toBe('pre-release 8.0.0-rc.6')
  expect(shortVersion('v0.0.0-20251030091458-49b1c1e932ae')).toBe('v0.0.0-…49b1c1e')
  expect(shortVersion('0.58.1-0.20261009181718-2f1f834330b2')).toBe('0.58.1-…2f1f834')
  expect(shortVersion('v28.5.1+incompatible')).toBe('v28.5.1+incompatible')
  expect(shortVersion('1.2.3-beta.1')).toBe('1.2.3-beta.1')
})
