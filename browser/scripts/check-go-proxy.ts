// Exercise the packaged cmd/go at the Fetch boundary. WebKit preflights an
// explicit User-Agent, which the Go module proxy does not allow.
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

import { goTrace } from '../pilot/go-driver.ts'

const pilot = fileURLToPath(new URL('../dist/pilot/', import.meta.url))
await import(join(pilot, 'wasm_exec.js'))
const original = globalThis.fetch
const requests: Request[] = []
try {
  globalThis.fetch = async (input, init) => {
    if (input === './go.wasm') {
      return new Response(Bun.file(join(pilot, 'go.wasm')), {
        headers: { 'Content-Type': 'application/wasm' },
      })
    }
    if (input === './std.json.gz') {
      // A module metadata lookup needs no standard library sources.
      return new Response(gzipSync('{"/g/go.env":""}'))
    }
    const request = new Request(input, init)
    requests.push(request)
    return request.url.endsWith('.mod')
      ? new Response('module example.org/demo\n')
      : Response.json({ Version: 'v1.0.0', Time: '2000-01-01T00:00:00Z' })
  }
  const files = new Map([['/s/go.mod', new TextEncoder().encode('module app\ngo 1.26\n')]])
  const { output } = await goTrace(files, '', false, console.log, {
    directory: './',
    scanOnly: true,
    selection: ['list', '-m', 'example.org/demo@v1.0.0'],
  })
  assert.equal(output.trim(), 'example.org/demo v1.0.0')
  assert.ok(requests.length > 0)
  for (const request of requests) {
    assert.equal(new URL(request.url).origin, 'https://proxy.golang.org')
    assert.equal(request.headers.has('User-Agent'), false, request.url)
  }
} finally {
  globalThis.fetch = original
}
