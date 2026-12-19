import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { pnpmTool, pnpmVersion } from '../pilot/pnpm-tool.ts'

const text = new TextEncoder()
function project(manifest: { packageManager?: string; engines?: { pnpm: string } }) {
  return new Map([
    ['pnpm-lock.yaml', text.encode("lockfileVersion: '9.0'")],
    ['package.json', text.encode(JSON.stringify(manifest))],
  ])
}

test('selects a locked project’s exact pnpm release from Corepack or engines', () => {
  const files = project({ packageManager: `pnpm@11.2.0+sha512.${'a'.repeat(128)}` })
  assert.equal(pnpmVersion(files), '11.2.0')
  files.delete('pnpm-lock.yaml')
  assert.equal(pnpmVersion(files), undefined)
  assert.equal(pnpmVersion(project({ packageManager: 'pnpm@10.0.1' })), '10.0.1')
  assert.equal(pnpmVersion(project({ engines: { pnpm: '12.3.4' } })), '12.3.4')
})

test('does not guess a release or override a conflicting package manager', () => {
  const engines = { pnpm: '12.3.4' }
  assert.equal(pnpmVersion(project({ engines: { pnpm: '^12.3.4' } })), undefined)
  assert.equal(pnpmVersion(project({ engines, packageManager: 'npm@10.0.0' })), undefined)
  assert.equal(pnpmVersion(project({ engines, packageManager: 'pnpm@latest' })), undefined)
  assert.equal(pnpmVersion(project({ engines, packageManager: 'pnpm@12.0.0' })), undefined)
})

const invalidVersion = /exact pnpm version/u
const mismatch = /Integrity check failed/u

test('downloads only the requested pnpm distribution and checks its registry digest', async () => {
  const original = globalThis.fetch
  const urls: string[] = []
  const name = '@pnpm/exe.linux-arm64-musl'
  const version = '12.3.4'
  const integrity = `sha512-${createHash('sha512').update('archive').digest('base64')}`
  const release = { name, version, dist: { integrity, tarball: 'https://other.invalid/tool.tgz' } }
  const responses = [
    Response.json(release),
    new Response('archive'),
    Response.json(release),
    new Response('changed'),
    Response.json({ ...release, name: 'pnpm', version: '11.28.12' }),
    new Response('archive'),
  ]
  globalThis.fetch = async (input) => {
    urls.push(input instanceof Request ? input.url : String(input))
    const response = responses.shift()
    assert.ok(response)
    return response
  }
  try {
    await assert.rejects(pnpmTool('../latest'), invalidVersion)
    assert.deepEqual(await pnpmTool(version), text.encode('archive'))
    assert.deepEqual(urls, [
      'https://registry.npmjs.org/@pnpm/exe.linux-arm64-musl/12.3.4',
      'https://registry.npmjs.org/@pnpm/exe.linux-arm64-musl/-/exe.linux-arm64-musl-12.3.4.tgz',
    ])
    await assert.rejects(pnpmTool(version), mismatch)
    assert.deepEqual(await pnpmTool('11.28.12', 'cli'), text.encode('archive'))
    assert.deepEqual(urls.slice(-2), [
      'https://registry.npmjs.org/pnpm/11.28.12',
      'https://registry.npmjs.org/pnpm/-/pnpm-11.28.12.tgz',
    ])
  } finally {
    globalThis.fetch = original
  }
})

test('checks an exact package manager against a compatible engines range', () => {
  const packageManager = 'pnpm@12.3.4'
  const pin = (pnpm: string) => pnpmVersion(project({ packageManager, engines: { pnpm } }))
  assert.equal(pin('>=12.0.0 <13'), '12.3.4')
  assert.equal(pin('^12.0.0'), '12.3.4')
  assert.equal(pin('>=13.0.0'), undefined)
  assert.equal(pin('invalid'), undefined)
})
