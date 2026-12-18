import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { download } from '../pilot/inputs.ts'
import { checkout } from '../pilot/repository.ts'
import { targetFor } from '../pilot/target.ts'

const badDigest = /Integrity check failed/u
const badPath = /Invalid repository path/u
const choice = /cmd\/one, cmd\/two/u
const badEntry = /single Go package/u
const sha = 'a'.repeat(40)
const tree = 'b'.repeat(40)
const request = {
  repository: 'https://github.com/example/project.git',
  ref: 'fix/next',
  directory: 'tools/',
  entry: '',
}
const text = new TextEncoder()
const source = 'package main\nfunc main() {}\n'
const blob = createHash('sha1')
  .update(`blob ${String(source.length)}\0${source}`)
  .digest('hex')

test('a moving branch resolves once and every selected file uses the resulting commit', async () => {
  const original = globalThis.fetch
  const urls: string[] = []
  const api = 'https://api.github.com/repos/example/project'
  const responses = [
    Response.json({ sha, commit: { tree: { sha: tree } } }),
    Response.json({
      truncated: false,
      tree: [
        { path: 'tools/main code.go', type: 'blob', size: source.length, sha: blob },
        { path: 'tools2/skip.go', type: 'blob' },
      ],
    }),
    new Response(source),
  ]
  globalThis.fetch = async (input) => {
    urls.push(input instanceof Request ? input.url : String(input))
    const response = responses.shift()
    assert.ok(response)
    return response
  }
  try {
    const project = await checkout(request, () => {})
    assert.equal(project.sha, sha)
    assert.equal(project.name, 'tools')
    assert.deepEqual([...project.files.keys()], ['main code.go'])
    assert.deepEqual(urls, [
      `${api}/commits/fix%2Fnext?per_page=1`,
      `${api}/git/trees/${tree}?recursive=1`,
      `https://raw.githubusercontent.com/example/project/${sha}/tools/main%20code.go`,
    ])
  } finally {
    globalThis.fetch = original
  }
})

test('rejects source paths outside the selected root and content that differs from the Git tree', async () => {
  await assert.rejects(
    checkout({ ...request, directory: '../other' }, () => {}),
    badPath,
  )
  await assert.rejects(download({ url: 'data:,tampered', blob, size: 8 }), badDigest)
})

test('checks npm tarballs against base64 SHA-512 pins', async () => {
  const pin = { url: 'data:,abc', sha512: createHash('sha512').update('abc').digest('base64') }
  assert.equal(new TextDecoder().decode(await download(pin)), 'abc')
  await assert.rejects(download({ ...pin, url: 'data:,changed' }), badDigest)
})

test('selects a single Go command and lets a Dockerfile or explicit entry resolve ambiguity', () => {
  const files = new Map([
    ['go.mod', text.encode('module example.test/cli')],
    ['main_test.go', text.encode(source)],
    ['cmd/one/start.go', text.encode(source)],
  ])
  assert.equal(targetFor(files, '').entry, './cmd/one')
  files.set('cmd/two/start.go', text.encode(source))
  assert.throws(() => targetFor(files, ''), choice)
  const recipe = text.encode(JSON.stringify({ images: ['example/base:dev'], goEntry: './cmd/two' }))
  assert.deepEqual(targetFor(files, '', recipe), {
    language: 'Go',
    entry: './cmd/two',
    images: ['example/base:dev'],
  })
  assert.equal(targetFor(files, 'cmd/one', recipe).entry, './cmd/one')
  assert.equal(targetFor(files, 'web/main.tsx', recipe).language, 'JavaScript')
  assert.throws(() => targetFor(files, '../outside'), badEntry)
})
