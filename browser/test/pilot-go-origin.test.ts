import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { fields, parse, string } from '../../shared/json.ts'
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
    const result = await readOrigin('https://github.com/example/lib.git', commit, 'demo', () => {})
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
const read = async () => await readOrigin(gitlabURL, commit, '', () => {})
const pathsPattern = /"(\d+\.go)"/gu

test('reads REST tree pages and batches only unique Git objects within the GraphQL budget', async () => {
  const original = globalThis.fetch
  let queries = 0
  const files = Array.from({ length: 101 }, (_, index) => {
    const text = String(index % 100)
    const id = createHash('sha1')
      .update(`blob ${String(text.length)}\0${text}`)
      .digest('hex')
    return { type: 'blob', mode: '100644', path: `${String(index)}.go`, id }
  })
  globalThis.fetch = async (input, init) => {
    assert.equal(init?.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    if (input !== graphURL) {
      const url = new URL(input instanceof Request ? input.url : input)
      assert.equal(url.searchParams.get('ref'), commit)
      const first = url.searchParams.get('page') === '1'
      return Response.json(first ? files.slice(0, 100) : files.slice(100), {
        headers: { 'X-Next-Page': first ? '2' : '' },
      })
    }
    assert.ok(typeof init.body === 'string')
    const query = string(fields(parse(init.body)).get('query'))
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
    assert.equal(new Map(result).get('0.go'), new Map(result).get('100.go'))
  } finally {
    globalThis.fetch = original
  }
})

test('checks GitLab batches against the REST tree', async () => {
  const original = globalThis.fetch
  const path = 'lib.go'
  globalThis.fetch = async (input) => {
    if (input !== graphURL) {
      return Response.json([{ ...file, path, id: sha }])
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
    if (input === graphURL) {
      batches++
      if (batches === 2) {
        return new Response(null, { status: 429 })
      }
      const nodes = [{ path, size: String(content.length), base64EncodedBlob: btoa(content) }]
      assert.ok(typeof init?.body === 'string' && init.body.includes(commit))
      return Response.json({ data: { project: { repository: { blobs: { nodes } } } } })
    }
    assert.equal(input, `${repository}/tree?ref=${commit}&recursive=true&per_page=100&page=1`)
    pages++
    return Response.json([{ ...file, path, id: sha }])
  }
  try {
    await assert.rejects(read(), rateLimited)
    const expected = [[path, new TextEncoder().encode(content)]]
    assert.deepEqual(await read(), expected)
    assert.deepEqual(await read(), expected)
    assert.deepEqual([pages, batches], [1, 3])
    const key = [...stored.keys()].find((url) => url.includes('/blobs/'))
    assert.ok(key !== undefined)
    stored.set(key, new Response('changed'))
    await assert.rejects(read(), badBlob)
  } finally {
    globalThis.fetch = original
    Reflect.deleteProperty(globalThis, 'caches')
  }
})
