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
const tooLarge = /GitLab archive exceeds 500 MiB/u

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
    assert.ok(Array.isArray(result))
    assert.deepEqual(result.map(([name]) => name).toSorted(), ['LICENSE', 'copy.go', 'foo bar.go'])
    assert.equal(new TextDecoder().decode(new Map(result).get('copy.go')), content)
    const base = `https://raw.githubusercontent.com/example/lib/${commit}`
    assert.deepEqual(files.toSorted(), [`${base}/LICENSE`, `${base}/demo/foo%20bar.go`])
  } finally {
    globalThis.fetch = original
  }
})

const gitlabURL = 'https://gitlab.com/example/team/module.git'
const archiveURL = `https://gitlab.com/api/v4/projects/example%2Fteam%2Fmodule/repository/archive.tar.gz?sha=${commit}&include_lfs_blobs=false`
const read = async () => await readOrigin(gitlabURL, commit, 'submodule', () => {})

test('requests one GitLab archive at the exact commit and keeps LFS pointers', async () => {
  const original = globalThis.fetch
  const requests: string[] = []
  const archive = new Uint8Array([0x1f, 0x8b, 0x08])
  globalThis.fetch = async (input, init) => {
    requests.push(input instanceof Request ? input.url : String(input))
    assert.equal(init?.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    assert.equal(init.cache, 'force-cache')
    return new Response(archive)
  }
  try {
    assert.deepEqual(await read(), archive)
    assert.deepEqual(requests, [archiveURL])
  } finally {
    globalThis.fetch = original
  }
})

test('reports the GitLab archive limit without issuing alternate requests', async () => {
  const original = globalThis.fetch
  const requests: string[] = []
  globalThis.fetch = async (input) => {
    requests.push(input instanceof Request ? input.url : String(input))
    return new Response(null, { status: 429 })
  }
  try {
    await assert.rejects(read(), rateLimited)
    assert.deepEqual(requests, [archiveURL])
  } finally {
    globalThis.fetch = original
  }
})

test('stops an oversized GitLab response without buffering the whole stream', async () => {
  const original = globalThis.fetch
  const chunk = new Uint8Array(1024 * 1024)
  let cancelled = false
  let chunks = 0
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream<Uint8Array>({
        pull(controller) {
          if (++chunks > 502) {
            throw new Error('Read beyond the archive limit')
          }
          controller.enqueue(chunk)
        },
        cancel() {
          cancelled = true
        },
      }),
    )
  try {
    await assert.rejects(read(), tooLarge)
    assert.ok(cancelled)
  } finally {
    globalThis.fetch = original
  }
})

test('checks a downloaded GitHub file against its tree blob ID', async () => {
  const original = globalThis.fetch
  globalThis.fetch = async (input) => {
    if (input === `https://api.github.com/repos/example/lib/git/trees/${commit}?recursive=1`) {
      return Response.json({ truncated: false, tree: [{ ...file, path: 'example.go' }] })
    }
    return new Response('changed')
  }
  try {
    await assert.rejects(
      readOrigin('https://github.com/example/lib.git', commit, '', () => {}),
      badBlob,
    )
  } finally {
    globalThis.fetch = original
  }
})
