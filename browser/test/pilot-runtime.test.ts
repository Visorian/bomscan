import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { alpineFiles, alpineRepositories, verifyAlpineSet } from '../pilot/runtime.ts'
import { targetFor } from '../pilot/target.ts'

test('requires a one-to-one match between the Alpine root and the selected image report', () => {
  const expected = [{ name: 'busybox', version: '1.37.0-r1' }]
  const installed = 'P:busybox\nV:1.37.0-r1\nA:x86_64\n\n'
  verifyAlpineSet(installed, expected)
  assert.throws(() => {
    verifyAlpineSet('', expected)
  })
  assert.throws(() => {
    verifyAlpineSet(installed.repeat(2), expected)
  })
  assert.throws(() => {
    verifyAlpineSet(installed.replace('-r1', '-r2'), expected)
  })
  assert.throws(() => {
    verifyAlpineSet(`${installed}P:curl\nV:8.0.0-r1\n`, expected)
  })
})

test('uses the single Go runtime destination only with the detected target', () => {
  const files = new Map([['go.mod', new Uint8Array()]])
  const runtime = {
    base: 'example:latest',
    binary: '/usr/bin/service',
    capability: 'cap_net_raw=ep',
    upgrade: true,
    packages: ['tzdata'],
    links: [{ path: '/usr/bin/alias', target: '/usr/bin/service' }],
  }
  const bytes = new TextEncoder().encode(JSON.stringify({ runtime }))
  assert.deepEqual(targetFor(files, '', bytes).runtime, runtime)
  assert.equal(targetFor(files, './cmd/other', bytes).runtime, undefined)
  assert.equal(targetFor(new Map(), '', bytes).runtime, undefined)
  const staged = new TextEncoder().encode(
    JSON.stringify({ runtime: { ...runtime, prebuilt: 'service' } }),
  )
  assert.deepEqual(targetFor(files, '', staged).runtime, runtime)
  files.set('service', new Uint8Array([42]))
  assert.equal(targetFor(files, '', staged).runtime, undefined)
})

const entryPoint = /entry point/u

test('keeps the original runtime paths for an absent command and checked-in files', () => {
  const files = new Map([
    ['go.mod', new Uint8Array()],
    ['LICENSE', new Uint8Array()],
  ])
  const runtime = {
    base: 'gcr.io/distroless/static:latest',
    binary: '/tool',
    files: [{ source: 'LICENSE', path: '/usr/share/doc/tool/notice' }],
    packages: [],
    links: [],
    upgrade: false,
  }
  const prebuilt = 'bin/tool'
  const recipe = new TextEncoder().encode(JSON.stringify({ runtime: { ...runtime, prebuilt } }))
  assert.deepEqual(targetFor(files, '', recipe).runtime, runtime)
  files.set(prebuilt, new Uint8Array())
  assert.equal(targetFor(files, '', recipe).runtime, undefined)
  files.delete(prebuilt)
  files.set('bin/tool/config', new Uint8Array())
  assert.equal(targetFor(files, '', recipe).runtime, undefined)
})

test('rejects unsupported Distroless targets before compilation unless the user selects an entry', () => {
  const files = new Map([['go.mod', new Uint8Array()]])
  const runtime = {
    base: 'gcr.io/distroless/static-debian42:debug',
    binary: '/server',
    upgrade: false,
    packages: [],
    links: [],
  }
  const recipe = new TextEncoder().encode(JSON.stringify({ runtime }))
  assert.throws(() => targetFor(files, '', recipe), entryPoint)
  assert.equal(targetFor(files, '.', recipe).runtime, undefined)
})

test('the base supplies an Alpine release and repository name, never a download host', () => {
  const main = 'https://dl-cdn.alpinelinux.org/alpine/v3.24/main'
  const community = 'https://cdn.alpinelinux.org/v3.24/community'
  assert.deepEqual(
    [...alpineRepositories(`${main}\n${community}\n`)],
    [
      ['main', 'v3.24'],
      ['community', 'v3.24'],
    ],
  )
  assert.throws(() => alpineRepositories('https://example.test/v3.24/main'))
  assert.throws(() => alpineRepositories(`${main}\n${main}`))
  assert.throws(() => alpineRepositories(`${main}/../community`))
})

test('downloads only the selected APK versions and rejects paths outside the mirror', () => {
  const main = '/inputs/main/x86_64/'
  const list = `${main}lib-1-r2.apk\n${main}runtime-2-r1.apk\n/inputs/community/x86_64/extra-3-r0.apk\n`
  assert.deepEqual(
    [...alpineFiles(list, 'lib-1-r2\nruntime-2-r0\n')],
    ['main/x86_64/runtime-2-r1.apk', 'community/x86_64/extra-3-r0.apk'],
  )
  for (const invalid of [
    '../package.apk',
    'https://example.test/malicious.apk',
    'name?query.apk',
  ]) {
    assert.throws(() => alpineFiles(main + invalid, ''))
  }
})
