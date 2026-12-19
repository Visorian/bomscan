import { test } from 'bun:test'
import assert from 'node:assert/strict'

import {
  downloadRuntimeFiles,
  validateRuntimeDownloadPath,
  validateRuntimeDownloadURL,
} from '../pilot/runtime-downloads.ts'

const badUrl = /public HTTPS file URL/u
const badPath = /Invalid runtime download destination/u
const deniedErr = /Build file download denied/u
const dupErr = /Duplicate runtime download destination/u
const limitErr = /exceed 192 MiB/u
const countErr = /limited to 16 files/u

test('validates public HTTPS file URLs and absolute destination paths', () => {
  assert.equal(
    validateRuntimeDownloadURL('https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl'),
    'https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl',
  )
  for (const url of [
    'http://dl.k8s.io/kubectl',
    'https://user:pass@dl.k8s.io/kubectl',
    'https://dl.k8s.io:8443/kubectl',
    'https://dl.k8s.io/kubectl?token=1',
    'https://dl.k8s.io/kubectl?',
    'https://dl.k8s.io/kubectl#frag',
    'https://service.localhost/kubectl',
    'https://mirror.internal/kubectl',
    'https://127.0.0.1/kubectl',
  ]) {
    assert.throws(() => validateRuntimeDownloadURL(url), badUrl, url)
  }

  assert.equal(validateRuntimeDownloadPath('/usr/local/bin/kubectl'), '/usr/local/bin/kubectl')
  for (const dest of [
    'usr/local/bin/kubectl',
    '/usr/../bin/kubectl',
    '/bin//kubectl',
    '/bin/./a',
  ]) {
    assert.throws(() => validateRuntimeDownloadPath(dest), badPath, dest)
  }
})

test('requests explicit user approval per URL, enforces bounds, and logs the digest', async () => {
  const approved: string[] = []
  const logs: string[] = []
  const payload = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0])
  const files = await downloadRuntimeFiles(
    [
      {
        url: 'https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl',
        path: '/usr/local/bin/kubectl',
        executable: true,
      },
      { url: 'https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl', path: '/bin/tool' },
    ],
    async (url) => {
      approved.push(url)
      return true
    },
    (msg) => {
      logs.push(msg)
    },
    async () => new Response(payload, { status: 200 }),
  )
  assert.deepEqual(approved, ['https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl'])
  assert.deepEqual(files.get('/usr/local/bin/kubectl'), payload)
  assert.equal(files.get('/bin/tool'), files.get('/usr/local/bin/kubectl'))
  assert.ok(logs.some((line) => line.includes('sha256:')))

  // Denying approval stops before making any HTTP fetch.
  await assert.rejects(
    downloadRuntimeFiles(
      [{ url: 'https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl', path: '/bin/kubectl' }],
      async () => false,
      () => {},
      async () => assert.fail('Must not fetch after user denied approval.'),
    ),
    deniedErr,
  )

  // Duplicate destinations and excessive file counts are rejected before fetching.
  await assert.rejects(
    downloadRuntimeFiles(
      [
        { url: 'https://example.org/a', path: '/bin/tool' },
        { url: 'https://example.org/b', path: '/bin/tool' },
      ],
      async () => true,
      () => {},
      async () => assert.fail('Unexpected download before checking all destinations.'),
    ),
    dupErr,
  )
  await assert.rejects(
    downloadRuntimeFiles(
      Array.from({ length: 17 }, (_, i) => ({
        url: `https://example.org/tool-${String(i)}`,
        path: `/bin/tool-${String(i)}`,
      })),
      async () => true,
      () => {},
      async () => assert.fail('Should reject >16 files before fetching.'),
    ),
    countErr,
  )

  // Streaming size bound rejects payloads exceeding 192 MiB.
  const bigChunk = new Uint8Array(64 * 1024 ** 2)
  await assert.rejects(
    downloadRuntimeFiles(
      [{ url: 'https://example.org/huge', path: '/bin/huge' }],
      async () => true,
      () => {},
      async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              for (let i = 0; i < 4; i++) {
                controller.enqueue(bigChunk)
              }
              controller.close()
            },
          }),
          { status: 200 },
        ),
    ),
    limitErr,
  )
})
