import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { fetchOver } from 'unkernel/web'

import { guestRequest } from '../loader/guest-request.ts'

test('rejects non-API destinations', () => {
  for (const path of [
    'https://example.com/api/',
    '//example.com/api/',
    '/api/../settings',
    '/settings',
  ]) {
    assert.throws(() => guestRequest(path, {}))
  }
})

test('sends a read to the guest without the page origin credentials or an Origin', () => {
  const mapped = guestRequest('/api/refresh?x=1', {
    headers: {
      cookie: 'pages-session=secret',
      authorization: 'Bearer secret',
      origin: 'https://example.com',
    },
  })
  assert.equal(mapped.url, 'http://localhost:3000/api/refresh?x=1')
  const headers = new Headers(mapped.init.headers)
  assert.deepEqual(
    [...headers],
    [
      ['accept', 'application/json'],
      ['accept-encoding', 'identity'],
    ],
  )
})

test('sends the settings JSON to the guest even when Firefox exposes no request body stream', async () => {
  const json = JSON.stringify({
    revision: 0,
    section: 'selection',
    selection: { owners: [], publicRepositories: ['unjs/ofetch'], repositories: [] },
  })
  const body = new TextEncoder().encode(json).buffer
  const mapped = guestRequest('/api/settings', { body: json, method: 'PUT' })
  assert.equal(new Headers(mapped.init.headers).get('origin'), 'http://localhost:3000')
  let wire = ''
  const socket = {
    readable: new Blob(['HTTP/1.1 204 No Content\r\n\r\n']).stream(),
    writable: new WritableStream<Uint8Array>({
      write(chunk) {
        wire += new TextDecoder().decode(chunk)
      },
    }),
  }
  const original = globalThis.Request
  try {
    // Firefox supports request.arrayBuffer() without exposing request.body.
    globalThis.Request = class extends original {
      public override get body(): null {
        return null
      }
    }
    await fetchOver(async () => socket, mapped.url, mapped.init)
  } finally {
    globalThis.Request = original
  }
  assert.ok(wire.startsWith('PUT /api/settings HTTP/1.1\r\n'))
  assert.ok(wire.includes(`Content-Length: ${String(body.byteLength)}\r\n`))
  assert.ok(wire.endsWith(`\r\n\r\n${json}`))
})
