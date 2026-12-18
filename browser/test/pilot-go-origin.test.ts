import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { readOrigin } from '../pilot/go-origin.ts'

const commit = 'a'.repeat(40)
const content = 'package demo\n'
const sha = createHash('sha1')
  .update(`blob ${String(content.length)}\0${content}`)
  .digest('hex')
const file = { type: 'blob', mode: '100644', size: content.length, sha }
const invalid = /Expected a public GitHub or GitLab module/u
const badBlob = /Integrity check failed/u
const rateLimited = /HTTP 429/u

test('limits origins to public Git hosts, immutable commits and safe paths', async () => {
  const origin = 'https://github.com/example/demo'
  await assert.rejects(
    readOrigin('https://github.com@other.invalid/a/b', commit, '', () => {}),
    invalid,
  )
  await assert.rejects(
    readOrigin(origin, 'main', '', () => {}),
    invalid,
  )
  await assert.rejects(
    readOrigin(origin, commit, '../secret', () => {}),
    invalid,
  )
})

test('reads only the selected module and inherits the repository license', async () => {
  const original = globalThis.fetch
  const files: string[] = []
  globalThis.fetch = async (input, init) => {
    assert.equal(init?.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    const url = input instanceof Request ? input.url : String(input)
    if (url === `https://api.github.com/repos/example/lib/git/trees/${commit}?recursive=1`) {
      assert.equal(init.cache, 'force-cache')
      return Response.json({
        truncated: false,
        tree: [
          { ...file, path: 'LICENSE' },
          { ...file, path: 'other/main.go' },
          { ...file, path: 'demo/foo bar.go' },
          { ...file, path: 'demo/link', mode: '120000' },
          { ...file, path: 'demo/nested/go.mod' },
          { ...file, path: 'demo/nested/large', size: 600 * 1024 ** 2 },
        ],
      })
    }
    files.push(url)
    return new Response(content)
  }
  try {
    const result = await readOrigin('https://github.com/example/lib.git', commit, 'demo', () => {})
    assert.deepEqual(result.map(([name]) => name).toSorted(), ['LICENSE', 'foo bar.go'])
    const base = `https://raw.githubusercontent.com/example/lib/${commit}`
    assert.deepEqual(files.toSorted(), [`${base}/LICENSE`, `${base}/demo/foo%20bar.go`])
  } finally {
    globalThis.fetch = original
  }
})

test('checks each GitLab file in a batch against the Git tree', async () => {
  const original = globalThis.fetch
  const paths = ['lib.go', 'other.go']
  const rows = [
    {
      tree: {
        blobs: {
          nodes: paths.map((path) => ({ ...file, path })),
          pageInfo: { hasNextPage: false },
        },
      },
    },
    { blobs: { nodes: paths.map((path) => ({ path, size: String(content.length) })) } },
    {
      blobs: {
        nodes: [
          { path: 'other.go', base64EncodedBlob: btoa('changed') },
          { path: 'lib.go', base64EncodedBlob: btoa(content) },
        ],
      },
    },
  ]
  globalThis.fetch = async (input, init) => {
    assert.equal(input, 'https://gitlab.com/api/graphql')
    assert.ok(typeof init?.body === 'string' && init.body.includes(commit))
    const repository = rows.shift()
    assert.ok(repository)
    return Response.json({ data: { project: { repository } } })
  }
  try {
    await assert.rejects(
      readOrigin('https://gitlab.com/example/module', commit, '', () => {}),
      badBlob,
    )
  } finally {
    globalThis.fetch = original
  }
})

test('retries a GitLab download with cached metadata and verifies the cached file again', async () => {
  const original = globalThis.fetch
  const stored = new Map<string, Response>()
  const cache = {
    match: async (key: string) => stored.get(key)?.clone(),
    async put(key: string, value: Response) {
      stored.set(key, value)
    },
    async delete(key: string) {
      return stored.delete(key)
    },
  }
  const path = 'lib.go'
  const rows = [
    { tree: { blobs: { nodes: [{ ...file, path }], pageInfo: { hasNextPage: false } } } },
    { blobs: { nodes: [{ path, size: String(content.length) }] } },
    null,
    { blobs: { nodes: [{ path, base64EncodedBlob: btoa(content) }] } },
  ]
  Object.assign(globalThis, { caches: { open: async () => cache } })
  globalThis.fetch = async () => {
    const repository = rows.shift()
    assert.notEqual(repository, undefined, 'unexpected request for cached GitLab data')
    return repository === null
      ? new Response(null, { status: 429 })
      : Response.json({ data: { project: { repository } } })
  }
  try {
    const read = async () =>
      await readOrigin('https://gitlab.com/example/module', commit, '', () => {})
    await assert.rejects(read(), rateLimited)
    const expected = [[path, new TextEncoder().encode(content)]]
    assert.deepEqual(await read(), expected)
    assert.equal(rows.length, 0)
    assert.deepEqual(await read(), expected)
    const key = [...stored.keys()].find((url) => url.includes('/blobs/'))
    assert.ok(key !== undefined)
    stored.set(key, new Response('changed'))
    await assert.rejects(read(), badBlob)
  } finally {
    globalThis.fetch = original
    Reflect.deleteProperty(globalThis, 'caches')
  }
})
