import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { crc32, inflateRawSync } from 'node:zlib'

import { fields, parse, string } from '../../shared/json.ts'
import { readOrigin } from '../pilot/go-origin.ts'

/** Reads the local entries of an archive and checks their CRC-32. */
function contents(zip: Uint8Array<ArrayBuffer>) {
  const view = new DataView(zip.buffer)
  const result: [string, Uint8Array][] = []
  let at = 0
  while (view.getUint32(at, true) === 0x04_03_4b_50) {
    const name = at + 30
    const body = name + view.getUint16(at + 26, true)
    const end = body + view.getUint32(at + 18, true)
    const bytes = new Uint8Array(inflateRawSync(zip.subarray(body, end)))
    assert.equal(crc32(bytes), view.getUint32(at + 14, true))
    assert.equal(bytes.length, view.getUint32(at + 22, true))
    result.push([new TextDecoder().decode(zip.subarray(name, body)), bytes])
    at = end
  }
  return result
}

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

test('reads each GitHub blob once and keeps every module path and inherited license', async () => {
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
          {
            ...file,
            path: 'LICENSE',
            size: 0,
            sha: createHash('sha1').update('blob 0\0').digest('hex'),
          },
          { ...file, path: 'other/main.go' },
          { ...file, path: 'demo/foo bar.go' },
          { ...file, path: 'demo/copy.go' },
          { ...file, path: 'demo/link', mode: '120000' },
          { ...file, path: 'demo/nested/go.mod' },
          { ...file, path: 'demo/nested/large', size: 600 * 1024 ** 2 },
        ],
      })
    }
    files.push(url)
    return new Response(url.endsWith('/LICENSE') ? '' : content)
  }
  try {
    const result = contents(
      await readOrigin('https://github.com/example/lib.git', commit, 'demo', () => {}),
    )
    assert.deepEqual(result.map(([name]) => name).toSorted(), ['LICENSE', 'copy.go', 'foo bar.go'])
    assert.equal(new TextDecoder().decode(new Map(result).get('copy.go')), content)
    const base = `https://raw.githubusercontent.com/example/lib/${commit}`
    assert.deepEqual(files.toSorted(), [`${base}/LICENSE`, `${base}/demo/foo%20bar.go`])
  } finally {
    globalThis.fetch = original
  }
})

const gitlabURL = 'https://gitlab.com/example/module'
const repository = 'https://gitlab.com/api/v4/projects/example%2Fmodule/repository'
const graphURL = 'https://gitlab.com/api/graphql'
const read = async (revision = commit) =>
  contents(await readOrigin(gitlabURL, revision, '', () => {}))
const pathsPattern = /"(\d+\.go)"/gu

function treePage(nodes: unknown[], endCursor: string | null = null) {
  const pageInfo = { hasNextPage: endCursor !== null, endCursor }
  return Response.json({
    data: { project: { repository: { tree: { blobs: { nodes, pageInfo } } } } },
  })
}

test('reads the tree with GraphQL and batches unique Git objects across pages', async () => {
  const original = globalThis.fetch
  let queries = 0
  const files = Array.from({ length: 101 }, (_, index) => {
    const text = String(index % 100)
    const id = createHash('sha1')
      .update(`blob ${String(text.length)}\0${text}`)
      .digest('hex')
    return { type: 'blob', mode: '100644', path: `${String(index)}.go`, sha: id }
  })
  globalThis.fetch = async (input, init) => {
    assert.equal(init?.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    assert.equal(input, graphURL)
    assert.ok(typeof init.body === 'string')
    const query = string(fields(parse(init.body)).get('query'))
    assert.ok(query.includes(commit))
    if (query.includes('tree(')) {
      if (query.includes('after:null')) {
        return treePage(files.slice(0, 100), 'page-2')
      }
      assert.ok(query.includes('after:"page-2"'))
      return treePage(files.slice(100))
    }
    const paths = Array.from(query.matchAll(pathsPattern), (match) => match[1] ?? '')
    assert.ok(paths.length <= 90 && !paths.includes('100.go'))
    queries++
    const nodes = paths.map((path) => {
      const text = path.slice(0, -3)
      return { path, size: String(text.length), base64EncodedBlob: btoa(text) }
    })
    return Response.json({ data: { project: { repository: { blobs: { nodes } } } } })
  }
  try {
    const result = await read()
    assert.equal(result.length, 101)
    assert.equal(queries, 4)
    assert.deepEqual(new Map(result).get('0.go'), new Map(result).get('100.go'))
  } finally {
    globalThis.fetch = original
  }
})

test('checks GitLab batches against the original Git blob ID', async () => {
  const original = globalThis.fetch
  const path = 'lib.go'
  globalThis.fetch = async (input, init) => {
    assert.equal(input, graphURL)
    if (typeof init?.body === 'string' && init.body.includes('tree(')) {
      return treePage([{ ...file, path }])
    }
    const nodes = [{ path, size: String(content.length), base64EncodedBlob: btoa('changed') }]
    return Response.json({ data: { project: { repository: { blobs: { nodes } } } } })
  }
  try {
    await assert.rejects(read(), badBlob)
  } finally {
    globalThis.fetch = original
  }
})

test('retries a GitLab download with cached metadata and verifies the cached file again', async () => {
  const original = globalThis.fetch
  const stored = new Map<string, Response>()
  const cache = {
    keys: async () => Array.from(stored.keys(), (key) => new Request(key)),
    match: async (key: string) => stored.get(key)?.clone(),
    async put(key: string, value: Response) {
      stored.set(key, value)
    },
    async delete(key: string) {
      return stored.delete(key)
    },
  }
  const path = 'lib.go'
  let pages = 0
  let batches = 0
  Object.assign(globalThis, { caches: { open: async () => cache } })
  globalThis.fetch = async (input, init) => {
    assert.equal(input, graphURL)
    assert.ok(typeof init?.body === 'string')
    if (init.body.includes('tree(')) {
      pages++
      return treePage([{ ...file, path }])
    }
    batches++
    if (batches === 2) {
      return new Response(null, { status: 429 })
    }
    const nodes = [{ path, size: String(content.length), base64EncodedBlob: btoa(content) }]
    return Response.json({ data: { project: { repository: { blobs: { nodes } } } } })
  }
  try {
    await assert.rejects(read(), rateLimited)
    const expected = [[path, new TextEncoder().encode(content)]]
    assert.deepEqual(await read(), expected)
    assert.deepEqual(await read(), expected)
    assert.deepEqual([pages, batches], [1, 3])
    // The same Git object in another revision needs a fresh tree, but
    // neither its size nor its contents need to be queried again.
    assert.deepEqual(await read('b'.repeat(40)), expected)
    assert.deepEqual([pages, batches], [2, 3])
    const key = [...stored.keys()].find((url) => url.includes('/blobs/'))
    assert.ok(key !== undefined)
    stored.set(key, new Response('changed'))
    await assert.rejects(read(), badBlob)
  } finally {
    globalThis.fetch = original
    Reflect.deleteProperty(globalThis, 'caches')
  }
})

test('uses the raw REST endpoint only for GitLab files above the GraphQL size limit', async () => {
  const original = globalThis.fetch
  const path = 'large.bin'
  const bytes = new Uint8Array(10 * 1024 ** 2 + 1)
  const blob = createHash('sha1')
    .update(`blob ${String(bytes.length)}\0`)
    .update(bytes)
    .digest('hex')
  const rest: string[] = []
  globalThis.fetch = async (input, init) => {
    if (input !== graphURL) {
      rest.push(input instanceof Request ? input.url : String(input))
      return new Response(bytes)
    }
    assert.ok(typeof init?.body === 'string')
    if (init.body.includes('tree(')) {
      return treePage([{ ...file, path, sha: blob }])
    }
    assert.ok(!init.body.includes('base64EncodedBlob'))
    const nodes = [{ path, size: String(bytes.length) }]
    return Response.json({ data: { project: { repository: { blobs: { nodes } } } } })
  }
  try {
    assert.equal(new Map(await read()).get(path)?.length, bytes.length)
    assert.deepEqual(rest, [`${repository}/blobs/${blob}/raw`])
  } finally {
    globalThis.fetch = original
  }
})
