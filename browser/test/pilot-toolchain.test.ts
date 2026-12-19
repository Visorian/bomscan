import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { staticTarget } from '../pilot/distroless.ts'
import {
  checkoutVersion,
  packageFlags,
  requestedSDK,
  selectSDK,
  responseFile,
} from '../pilot/go-sdk.ts'
import { verifiedRelease } from '../pilot/repository.ts'
import { targetFor } from '../pilot/target.ts'

const encode = (text: string) => new TextEncoder().encode(text)
const files = new Map([['go.mod', encode('module example.org/app\n')]])
test('shallow builds use the module major only for implicit Go output', () => {
  const sha = 'abcd'.repeat(10)
  const date = '2026-03-09T14:07:01Z'
  const mod = encode('module example.org/app/v4\n')
  assert.equal(checkoutVersion(sha, date, mod, true), 'v4.0.0-20260309140701-abcdabcdabcd')
  const commented = encode('// Header\nmodule "example.org/tool/v4" // comment\n')
  assert.equal(checkoutVersion(sha, date, commented, true), 'v4.0.0-20260309140701-abcdabcdabcd')
  assert.equal(checkoutVersion(sha, date, mod, false), 'v0.0.0-20260309140701-abcdabcdabcd')
  assert.throws(() => checkoutVersion(sha, '', mod, true))
  const unversioned = files.get('go.mod')
  assert.equal(
    checkoutVersion(sha, date, unversioned, true, 'v2.2.1-rc.1'),
    'v0.0.0-20260309140701-abcdabcdabcd',
  )
  assert.equal(checkoutVersion(sha, date, unversioned, true, 'v1.2.3'), 'v1.2.3')
  assert.equal(checkoutVersion(sha, date, mod, true, 'v4.2.1'), 'v4.2.1')
  assert.equal(checkoutVersion(sha, date, mod, false, 'v3.2.1'), 'v3.2.1')
})

test('maps an amd64 Distroless tag to its index and rejects other architectures', () => {
  const plan = {
    base: 'gcr.io/distroless/static:latest-amd64',
    packages: [],
    links: [],
    binary: '/app',
    upgrade: false,
  }
  assert.deepEqual(staticTarget(plan), { image: 'static', tag: 'latest' })
  assert.throws(() => staticTarget({ ...plan, base: 'gcr.io/distroless/static:latest-arm64' }))
})

test('retains the single named Go file from a build instruction', () => {
  const recipe = encode(JSON.stringify({ goEntry: 'main.go' }))
  assert.equal(targetFor(files, '', recipe).entry, './main.go')
  assert.throws(() => targetFor(files, '../bad.go', recipe))
})

test('uses the builder SDK or the project release file and fetches only the selected directory', () => {
  const releases = { default: '1.28.1', versions: ['1.28.1', '1.26.9', '1.26.11', '1.23.3'] }
  const project = new Map([['.go-version', encode('go1.26.9\n')]])
  assert.equal(requestedSDK(project, 'golang:1.26-alpine'), '1.26')
  assert.equal(requestedSDK(project, 'golang:alpine'), undefined)
  assert.equal(requestedSDK(project, 'docker.io/library/golang:1.23.3'), '1.23.3')
  assert.equal(requestedSDK(project), '1.26.9')
  assert.equal(selectSDK(releases, '1.26').directory, './go/1.26.11/')
  assert.equal(selectSDK(releases, '1.26.9').directory, './go/1.26.9/')
  assert.deepEqual(selectSDK(releases, '1.26.7'), {
    version: '1.28.1',
    directory: './',
    missing: true,
  })
  assert.throws(() => selectSDK({ default: '../bad', versions: ['../bad'] }))
})

test('keeps build tags and explicit module mode when planning a full Go build', () => {
  const list = ['list', '-deps', '-json=Name', '-tags=netgo,sqlite', '-mod=readonly', './cmd/app']
  assert.deepEqual(packageFlags(list, true), ['-mod=readonly', '-tags=netgo,sqlite'])
  assert.deepEqual(packageFlags(['list', '-tags=feature', '.'], true), [
    '-mod=vendor',
    '-tags=feature',
  ])
  assert.deepEqual(packageFlags([], false), ['-mod=readonly'])
})

test('uses the response syntax of the compiler it invokes', () => {
  const values = ['-p', 'a b', String.raw`a\b`, 'a\nb']
  assert.equal(
    responseFile(values, 25),
    String.raw`-p
a b
a\\b
a\nb`,
  )
  assert.equal(responseFile(values, 27), values.map((value) => JSON.stringify(value)).join('\n'))
})

test('confirms the exact release ref and commit before stamping a main module', async () => {
  const original = globalThis.fetch
  const sha = 'a'.repeat(40)
  const time = '2026-03-22T09:30:55Z'
  const request = {
    repository: 'https://github.com/example/project',
    directory: '',
    ref: 'v1.2.3',
    entry: '',
  }
  globalThis.fetch = async (input) => {
    assert.equal(
      input instanceof Request ? input.url : String(input),
      'https://api.github.com/repos/example/project/commits/refs%2Ftags%2Fv1.2.3?per_page=1',
    )
    return Response.json({ sha, commit: { committer: { date: time } } })
  }
  try {
    assert.deepEqual(await verifiedRelease(request, sha), { tag: request.ref, time })
    assert.equal(await verifiedRelease({ ...request, ref: 'feature' }, sha), null)
    assert.equal(await verifiedRelease({ ...request, directory: 'nested' }, sha), null)
    await assert.rejects(verifiedRelease(request, 'b'.repeat(40)))
  } finally {
    globalThis.fetch = original
  }
})

test('uses only release tags pointing at a default branch or commit ID', async () => {
  const sha = 'a'.repeat(40)
  const time = '2026-03-22T09:30:55Z'
  const original = globalThis.fetch
  const request = {
    repository: 'https://github.com/example/project',
    directory: '',
    entry: '',
    ref: '',
  }
  const tags = [
    { name: 'unstable', commit: { sha } },
    { name: 'v2.0.0', commit: { sha: 'b'.repeat(40) } },
  ]
  globalThis.fetch = async (input) => {
    assert.equal(
      input instanceof Request ? input.url : String(input),
      'https://api.github.com/repos/example/project/tags?per_page=100',
    )
    return Response.json(tags)
  }
  try {
    assert.equal(await verifiedRelease(request, sha, time), null)
    tags.push({ name: 'v1.2.3', commit: { sha } })
    assert.deepEqual(await verifiedRelease(request, sha, time), { tag: 'v1.2.3', time })
    assert.deepEqual(await verifiedRelease({ ...request, ref: sha }, sha, time), {
      tag: 'v1.2.3',
      time,
    })
    tags.push({ name: 'v1.2.4', commit: { sha } })
    await assert.rejects(verifiedRelease(request, sha, time))
  } finally {
    globalThis.fetch = original
  }
})
