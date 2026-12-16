import { test } from 'bun:test'
import assert from 'node:assert/strict'

import type { Tailnet } from '../../shared/browser-engine.ts'
import { connectTailnet, networkSpec } from '../loader/tailscale.ts'

type Client = Parameters<typeof connectTailnet>[0]
type Status = ReturnType<Client['status']>

const router = {
  id: 1,
  name: 'router.example.ts.net',
  hostname: 'router',
  address: '100.64.0.2',
  online: true,
}
const login: Status = {
  state: 'needs-login',
  authURL: 'https://login.tailscale.com/a/example',
  exitNodes: [],
  exitNode: null,
}

function setup(initial: Status) {
  let current = initial
  let listener: ((status: Status) => void) | undefined
  const selections: (string | null)[] = []
  const controller = new AbortController()
  const views: Tailnet[] = []
  const session = connectTailnet(
    {
      status: () => current,
      on(_event, update) {
        listener = update
        return () => {
          listener = undefined
        }
      },
      setExitNode(address) {
        selections.push(address)
      },
    },
    {
      signal: controller.signal,
      tailnet(view) {
        views.push(view)
      },
    },
  )
  return {
    ...session,
    views,
    selections,
    controller,
    emit(status: Status) {
      current = status
      listener?.(status)
    },
  }
}

test('Tailscale waits for the chosen online exit node and reports route loss and recovery', async () => {
  const guest = setup(login)
  assert.deepEqual(guest.views.at(-1), { state: 'login', url: login.authURL })
  const online: Status = { state: 'running', exitNode: null, exitNodes: [router] }
  guest.emit(online)
  const chooser = guest.views.at(-1)
  assert.ok(chooser?.state === 'choose')
  chooser.choose('100.64.0.3')
  guest.emit({ ...online, exitNodes: [{ ...router, online: false }] })
  chooser.choose(router.address)
  assert.deepEqual(guest.selections, [])
  guest.emit(online)
  chooser.choose(router.address)
  assert.deepEqual(guest.selections, [router.address])
  assert.equal(guest.views.at(-1)?.state, 'unavailable')
  const route = { selected: router.address, peer: router, usable: true }
  guest.emit({ ...online, exitNode: route })
  await guest.ready
  assert.deepEqual(guest.views.at(-1), { state: 'connected', node: 'router' })
  guest.emit({ ...online, exitNode: { ...route, usable: false, reason: 'offline' } })
  assert.equal(guest.views.at(-1)?.state, 'unavailable')
  guest.emit({ ...online, exitNode: route })
  assert.equal(guest.views.at(-1)?.state, 'connected')
  guest.dispose()
  guest.emit(login)
  assert.equal(guest.views.at(-1)?.state, 'connected')
})

test('setup rejects an unexpected sign-in host and can be cancelled with no exit nodes', async () => {
  const invalid = setup({ ...login, authURL: 'https://login.tailscale.com.example.org/a/example' })
  await assert.rejects(invalid.ready, {
    message: 'The Tailscale sign-in address could not be verified.',
  })
  assert.equal(invalid.views.length, 0)
  invalid.dispose()
  const empty = setup({ state: 'running', exitNodes: [], exitNode: null })
  empty.controller.abort()
  await assert.rejects(empty.ready, { message: 'Tailscale setup cancelled.' })
  empty.dispose()
})

test('Tailscale uses a temporary identity and has no relay destinations', () => {
  const spec = networkSpec({ kind: 'tailscale' })
  assert.deepEqual(spec.backend, { kind: 'wisp', servers: [] })
  assert.equal(spec.tailscale?.ephemeral, true)
})
