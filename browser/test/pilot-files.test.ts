import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'

import { MemoryFs } from 'unkernel/web'

import { buildFiles, preload } from '../pilot/build-files.ts'

const first = 'https://files.example.org/first.dat'
const second = 'https://files.example.org/second.dat'
const denied = /download denied/u

test('queues distinct script requests and shares each decision only within the build', async () => {
  const inputs = new MemoryFs()
  const prompts: string[] = []
  const downloads: string[] = []
  const decide = Promise.withResolvers<boolean>()
  const started = Promise.withResolvers<string>()
  const file = buildFiles(
    inputs,
    async (url) => {
      prompts.push(url)
      started.resolve(url)
      return url === first ? await decide.promise : true
    },
    () => {},
    async (url, init) => {
      downloads.push(url)
      assert.equal(init.credentials, 'omit')
      assert.equal(init.redirect, 'error')
      assert.equal(init.referrerPolicy, 'no-referrer')
      assert.equal(init.targetAddressSpace, 'public')
      assert.equal(init.cache, 'no-store')
      return new Response('asset bytes')
    },
  )
  const blocked = file(first)
  const allowed = file(second)
  const duplicate = file('https://files.example.org:443/second.dat')
  assert.equal(await started.promise, first)
  assert.deepEqual(prompts, [first])
  assert.deepEqual(downloads, [])
  decide.resolve(false)
  await assert.rejects(blocked, denied)
  await assert.rejects(file(first), denied)
  const path = await allowed
  assert.equal(await duplicate, path)
  assert.deepEqual(prompts, [first, second])
  assert.deepEqual(downloads, [second])
  assert.equal(inputs.readText(path.slice('/archives/'.length)), 'asset bytes')

  const next = buildFiles(
    new MemoryFs(),
    async () => false,
    () => {},
  )
  await assert.rejects(next(second), denied)
})

const invalid = /public HTTPS file/u
test('refuses private destinations and credential-bearing URLs before prompting', async () => {
  const file = buildFiles(
    new MemoryFs(),
    async () => assert.fail('Unexpected prompt'),
    () => {},
  )
  await Promise.all(
    [
      'http://files.example.org/archive',
      'https://user:pass@files.example.org/archive',
      'https://127.1/archive',
      'https://[::1]/archive',
      'https://host.local/archive',
      'https://intranet/archive',
      'https://files.example.org:8443/archive',
      `${first}?key=private`,
      `${first}#fragment`,
    ].map(async (url) => {
      await assert.rejects(file(url), invalid)
    }),
  )
})

test('Bun routes named, namespace, default and CommonJS HTTPS imports through the same adapter', () => {
  // Start with a clean module cache and leave the test runner's HTTPS module intact.
  const check = `
    const original = require('https').get
    ${preload}
    const { get } = await import('node:https')
    const legacy = await import('https')
    const assert = require('node:assert/strict')
    assert.notEqual(get, original)
    assert.equal(get, legacy.get)
    assert.equal(get, legacy.default.get)
    assert.equal(get, require('node:https').get)
  `
  execFileSync(process.execPath, ['-e', check])
})
