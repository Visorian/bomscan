import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'

import { officialImage } from '../pilot/official.ts'

const commit = 'a'.repeat(40)
const tree = 'b'.repeat(40)
const encoder = new TextEncoder()
const archive = new Uint8Array(gzipSync(new Uint8Array(1024)))
const raw = 'https://raw.githubusercontent.com'
const header = `GitRepo: https://github.com/example/base.git
GitCommit: ${commit}`
const tags = `Tags: latest, 1
Architectures: amd64, arm64v8
Directory: base`

function upstream(metadata: string, files: Map<string, Uint8Array<ArrayBuffer>>, published = '') {
  const entries = Array.from(files, ([path, data]) => ({
    path: `base/${path}`,
    type: 'blob',
    size: data.length,
    sha: createHash('sha1')
      .update(`blob ${String(data.length)}\0`)
      .update(data)
      .digest('hex'),
  }))
  globalThis.fetch = async (input, init) => {
    assert.equal(init?.credentials, 'omit')
    const url = input instanceof Request ? input.url : String(input)
    if (url === `${raw}/docker-library/official-images/master/library/demo`) {
      return new Response(metadata)
    }
    if (url === `${raw}/docker-library/repo-info/master/repos/demo/remote/1.md`) {
      return new Response(published)
    }
    const api = 'https://api.github.com/repos/example/base'
    if (url === `${api}/commits/${commit}?per_page=1`) {
      return Response.json({
        sha: commit,
        commit: { tree: { sha: tree }, committer: { date: '2026-03-22T09:30:55Z' } },
      })
    }
    if (url === `${api}/git/trees/${tree}?recursive=1`) {
      return Response.json({ truncated: false, tree: entries })
    }
    const prefix = `${raw}/example/base/${commit}/base/`
    assert.ok(url.startsWith(prefix), url)
    const data = files.get(url.slice(prefix.length))
    assert.ok(data)
    return new Response(data)
  }
}

const unsupported = /unsupported Dockerfile/u
test('uses the architecture-specific commit for a scratch rootfs and refuses additional steps', async () => {
  const original = globalThis.fetch
  const dockerfile = 'FROM scratch\nADD rootfs.tar.gz /\nCMD ["/bin/sh"]\n'
  const files = new Map([
    ['Dockerfile', encoder.encode(dockerfile)],
    ['rootfs.tar.gz', archive],
  ])
  try {
    upstream(`${header}\n\n${tags}\narm64v8-GitCommit: ${commit}\nGitCommit: ${tree}`, files)
    const resolved = await officialImage('docker.io/library/demo', 'arm64v8')
    assert.deepEqual(resolved.layers, [archive])
    assert.ok(resolved.source.includes('upstream root filesystem'))
    files.set('Dockerfile', encoder.encode(`${dockerfile}RUN apk add curl`))
    upstream(`${header}\n\n${tags}`, files)
    await assert.rejects(officialImage('demo', 'amd64'), unsupported)
  } finally {
    globalThis.fetch = original
  }
})

const invalid = /Expected a Docker Official Image/u
const ambiguous = /Expected one Docker Official Images recipe/u
const unpinned = /pinned to a GitHub commit/u
test('rejects digest references, ambiguous tags and non-GitHub sources', async () => {
  const original = globalThis.fetch
  try {
    upstream(`${header}\n\n${tags}\n\n${tags}`, new Map())
    await assert.rejects(officialImage(`demo:1@sha256:${'a'.repeat(64)}`, 'amd64'), invalid)
    await assert.rejects(officialImage('demo:1', 'amd64'), ambiguous)
    upstream(`${header.replace('github.com', 'github.com.other.invalid')}\n\n${tags}`, new Map())
    await assert.rejects(officialImage('demo:1', 'amd64'), unpinned)
  } finally {
    globalThis.fetch = original
  }
})

const unpublished = /has not confirmed/u
const integrity = /OCI integrity check failed/u
test('checks the published platform manifest and verifies layer bytes independently of Git', async () => {
  const original = globalThis.fetch
  const files = new Map<string, Uint8Array<ArrayBuffer>>()
  function blob(bytes: Uint8Array<ArrayBuffer>) {
    const hash = createHash('sha256').update(bytes).digest('hex')
    files.set(`blobs/sha256/${hash}`, bytes)
    return { digest: `sha256:${hash}`, size: bytes.length }
  }
  const platform = { os: 'linux', architecture: 'amd64' }
  const config = blob(encoder.encode(JSON.stringify(platform)))
  const layer = { ...blob(archive), mediaType: 'application/vnd.oci.image.layer.v1.tar+gzip' }
  const manifest = blob(encoder.encode(JSON.stringify({ config, layers: [layer] })))
  files.set(
    'index.json',
    encoder.encode(JSON.stringify({ manifests: [{ ...manifest, platform }] })),
  )
  const metadata = `${header}\nBuilder: oci-import\nFile: index.json\n\n${tags}`
  const published = `$ docker pull demo@${manifest.digest}`
  try {
    upstream(metadata, files, published)
    const resolved = await officialImage('library/demo:1', 'amd64')
    assert.deepEqual(resolved.layers, [archive])
    assert.ok(resolved.source.includes(manifest.digest))
    upstream(metadata, files)
    await assert.rejects(officialImage('demo:1', 'amd64'), unpublished)
    files.set(`blobs/${layer.digest.replace(':', '/')}`, archive.with(4, 1))
    upstream(metadata, files, published)
    await assert.rejects(officialImage('demo:1', 'amd64'), integrity)
  } finally {
    globalThis.fetch = original
  }
})
