import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { compatible } from '../pilot/pnpm-lock.ts'
import { readYaml } from '../pilot/pnpm-yaml.ts'

const lockfile = String.raw`---
lockfileVersion: '9.0' # written by pnpm
importers:

  .:
    configDependencies: {}
---
lockfileVersion: '9.0'
packages:
  '@scope/a@1.0.0':
    resolution: {integrity: sha512-a+/b==, tarball: https://example.org/a.tgz}
    engines: {node: '>=18, <20', npm: "a\x41\u0042\n"}
    cpu: [x64, '!arm'] # target
    libc: []
    os:
      - linux
    hasBin: true
    deprecated: |-
      Use this: b

        # no comment
      - c
  file:b:
    bundledDependencies:
    - c
    - d
    deprecated: >
      one
      two

      three
        four
snapshots:
  ? 'a@1.0.0(b@1.0.0)'
  : dependencies:
      it's: 1.0.0(c@1.0.0)
    transitivePeerDependencies:
      - d
  ? b@1.0.0
  : {}
time: 1.5
empty:
`
test('reads the syntax of pnpm with its types', () => {
  const expected = [
    { lockfileVersion: '9.0', importers: { '.': { configDependencies: {} } } },
    {
      lockfileVersion: '9.0',
      packages: {
        '@scope/a@1.0.0': {
          resolution: { integrity: 'sha512-a+/b==', tarball: 'https://example.org/a.tgz' },
          engines: { node: '>=18, <20', npm: 'aAB\n' },
          cpu: ['x64', '!arm'],
          libc: [],
          os: ['linux'],
          hasBin: true,
          deprecated: 'Use this: b\n\n  # no comment\n- c',
        },
        'file:b': {
          bundledDependencies: ['c', 'd'],
          deprecated: 'one two\nthree\n  four\n',
        },
      },
      snapshots: {
        'a@1.0.0(b@1.0.0)': {
          dependencies: { "it's": '1.0.0(c@1.0.0)' },
          transitivePeerDependencies: ['d'],
        },
        'b@1.0.0': {},
      },
      time: 1.5,
      empty: null,
    },
  ]
  assert.deepEqual(readYaml(lockfile), expected)
  assert.deepEqual(readYaml(lockfile.replaceAll('\n', '\r\n')), expected)
})

const UNSUPPORTED = /Unsupported YAML in the pnpm lockfile/u
test.each([
  ['an anchor', 'os: &linux [linux]'],
  ['an alias', 'os: *linux'],
  ['a tag', 'os: !!seq [linux]'],
  ['a tag that looks like a negated platform', 'os: [!win32]'],
  ['a merge key', '<<: {os: [linux]}'],
  ['a repeated key', 'os: [linux]\nos: [darwin]'],
  ['a list over several lines', 'os: [linux,\n  darwin]'],
  ['a value over several lines', 'os: linux\n  darwin'],
  ['a quoted value over several lines', 'os: "linux\n  darwin"'],
  ['a mapping in a list', 'os: [linux: darwin]'],
  ['an unfinished list', 'os: [linux'],
  ['text after a list', 'os: [linux] darwin'],
  ['a comment without a space', 'os: [linux]#darwin'],
  ['a colon in a plain value', 'os: linux: darwin'],
  ['inconsistent indentation', 'a:\n    b: 1\n  c: 2'],
  ['an indented tab', 'a:\n\tb: 1'],
  ['an explicit key without a value', '? a\nb: 1'],
  ['an octal number', 'a: 010'],
  ['a directive', '%YAML 1.2\n---\na: 1'],
  ['content after a document marker', '--- {a: 1}'],
  ['an end marker', 'a: 1\n...\n'],
  ['a control character', 'a: b\u0000'],
  ['a merge conflict', '<<<<<<< HEAD\na: 1\n=======\na: 2\n>>>>>>> main'],
])('rejects %s', (_, text) => {
  assert.throws(() => readYaml(text), UNSUPPORTED)
})

const supports = (os: unknown) => compatible(new Map([['os', os]]), 'arm64', 'musl')
test('reads a platform list that the lock reader of the server left as text', () => {
  assert.ok(supports('[linux] # target'))
  assert.ok(supports('[\'!win32\', "!darwin"]'))
  assert.ok(supports('[]'))
  assert.ok(supports('!win32'))
  assert.equal(supports('[darwin] # linux'), false)
  for (const unknown of ['&a [linux]', '*a', '[linux', '[*a]', 'linux # target']) {
    assert.throws(() => supports(unknown))
  }
})
