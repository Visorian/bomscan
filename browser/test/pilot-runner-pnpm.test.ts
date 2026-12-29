import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { runnerBundleFiles } from '../pilot/production-files.ts'
import { runnerPnpm, runnerWorkspace } from '../pilot/runner-pnpm.ts'
import { runnerRegistry } from '../pilot/runner-registry.ts'
import type { RunnerStep } from '../pilot/runner-worker.ts'

const inputs = new TextEncoder()
const invalidPlan = /runner/u

test('isolates the overrides copied by a runner from project installation settings', () => {
  const block = "overrides:\n  'a>b': ^1.2.3\n  'c@<1.2.0': 1.2.0\n"
  const workspace = `packages:\n  - '**'\n${block}registry: https://untrusted.invalid/\n`
  assert.equal(runnerWorkspace(inputs.encode(workspace)), block)
  assert.throws(
    () => runnerWorkspace(inputs.encode('overrides:\n  a: file:../elsewhere\n')),
    invalidPlan,
  )
})

test('rejects runner options, non-registry specifiers and unsafe output paths before boot', async () => {
  const plan = { version: '12.3.4', workdir: '/app', packages: ['@sample/lib@1.2.3'] }
  for (const change of [
    { workdir: '/app/../bin' },
    { packages: ['--ignore-scripts=false'] },
    { packages: ['lib@https://untrusted.invalid/code.tgz'] },
    { overrides: 'missing.yaml' },
  ]) {
    // oxlint-disable-next-line no-await-in-loop -- check each invalid input independently.
    await assert.rejects(
      runnerPnpm({ ...plan, ...change }, new Map(), () => {}),
      invalidPlan,
    )
  }
})

test('a failed optional trace releases its worker before the runner install starts', async () => {
  const original = { fetch, Worker }
  const version = '12.3.4'
  const name = '@pnpm/exe.linux-arm64-musl'
  const integrity = `sha512-${createHash('sha512').update('tool').digest('base64')}`
  const archive = { bytes: Uint8Array.of(42), copied: [] }
  const steps: string[] = []
  class Guest extends EventTarget {
    postMessage(request: RunnerStep) {
      const installing = 'plan' in request
      steps.push(installing ? 'install' : 'trace')
      const data = installing ? { output: archive } : { error: 'Trace failed' }
      this.dispatchEvent(new MessageEvent('message', { data }))
    }

    terminate() {
      steps.push('stop')
    }
  }
  Object.assign(globalThis, {
    Worker: Guest,
    location: new URL('https://example.org/pilot/run.js'),
  })
  const responses = [Response.json({ name, version, dist: { integrity } }), new Response('tool')]
  globalThis.fetch = async () => {
    const response = responses.shift()
    assert.ok(response)
    return response
  }
  try {
    const plan = { version, workdir: '/app', packages: ['pg'], standalone: true }
    const result = await runnerPnpm(plan, new Map(), () => {})
    assert.deepEqual(result, archive)
    assert.deepEqual(steps, ['trace', 'stop', 'install', 'stop'])
  } finally {
    Object.assign(globalThis, original)
    Reflect.deleteProperty(globalThis, 'location')
  }
})

test('only serves official npm tarballs whose contents match registry metadata', async () => {
  const archive = 'verified package bytes'
  const integrity = `sha512-${createHash('sha512').update(archive).digest('base64')}`
  const url = 'https://registry.npmjs.org/@scope/demo/-/demo-1.0.0.tgz'
  const guest = 'http://npm.invalid'
  const metadata = {
    name: '@scope/demo',
    versions: {
      '1.0.0': { dist: { integrity, tarball: url } },
      '2.0.0': { dist: { integrity, tarball: 'https://untrusted.invalid/other.tgz' } },
    },
  }
  const requests: string[] = []
  const registry = runnerRegistry(
    () => {},
    async (target, init) => {
      requests.push(target)
      assert.equal(init.credentials, 'omit')
      assert.equal(init.redirect, 'error')
      return target === url
        ? new Response(requests.length === 2 ? archive : 'changed')
        : Response.json(metadata)
    },
  )
  for (const path of ['/@scope/demo/-/demo-1.0.0.tgz', '/@scope%2Fdemo?key=secret', '/a/b']) {
    // oxlint-disable-next-line no-await-in-loop -- these requests precede registration.
    assert.equal((await registry(new Request(guest + path))).ok, false)
  }
  assert.deepEqual(requests, [])
  const response = await registry(new Request(`${guest}/@scope%2Fdemo`))
  const pin = `${guest}/@scope/demo/-/demo-1.0.0.tgz`
  assert.ok((await response.text()).includes(pin))
  assert.equal((await registry(new Request(`${guest}/@scope/demo/-/demo-2.0.0.tgz`))).ok, false)
  assert.equal(await (await registry(new Request(pin))).text(), archive)
  assert.equal((await registry(new Request(pin))).ok, false)
  assert.deepEqual(requests, ['https://registry.npmjs.org/@scope%2Fdemo', url, url])
})

test('runner keeps regular map siblings, vendor chunks and version evidence from installed packages', () => {
  const paths = [
    'index.js',
    'index.js.map',
    'vendor/tool.mjs',
    'notice.LICENSE.txt',
    'yarn.lock',
    'inline.cjs',
    'other.js',
    'other.js.map',
    'absent.js.map',
  ]
  const files = paths.map((path) => `./app/node_modules/lib/${path}`)
  const marked = new Set(
    ['index.js.map', 'inline.cjs', 'absent.js.map'].map((path) => `./app/node_modules/lib/${path}`),
  )
  const selected = runnerBundleFiles([...files, './app/pnpm-lock.yaml'], marked)
  assert.deepEqual(
    selected,
    files.filter((path) => !path.includes('/other.')),
  )
})
