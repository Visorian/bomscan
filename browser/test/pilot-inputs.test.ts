import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { download, loadArchive } from '../pilot/inputs.ts'

const unsafeName = /Unsafe or duplicate/u
const badLink = /Unsupported Nix archive link/u
const badDigest = /Integrity check failed/u

// Minimal NAR with a link to a nested executable. The two spaces after
// "executable" encode the empty field that follows that marker.
function archive(name: string, target: string) {
  const tokens = [
    'nix-archive-1 ( type directory',
    `entry ( name alias node ( type symlink target ${target} ) )`,
    'entry ( name bin node ( type directory',
    `entry ( name ${name} node ( type regular executable  contents hello ) )`,
    ') ) )',
  ]
  const body = Buffer.concat(
    tokens
      .join(' ')
      .split(' ')
      .map((word) => {
        const field = Buffer.alloc(8 + Math.ceil(word.length / 8) * 8)
        field.writeUInt32LE(word.length)
        field.write(word, 8)
        return field
      }),
  )
  return {
    url: `data:application/octet-stream;base64,${body.toString('base64')}`,
    sha256: createHash('sha256').update(body).digest('hex'),
  }
}

async function unpack(name: string, target: string) {
  return await loadArchive(archive(name, target), async (bytes) => bytes)
}

test('loads executable bytes and resolves document links within the archive', async () => {
  const files = await unpack('app', 'bin/app')
  assert.equal(new TextDecoder().decode(files.get('alias')?.data), 'hello')
  assert.equal(files.get('bin/app')?.executable, true)
})

test('rejects unsafe archive names and targets outside the source tree', async () => {
  await assert.rejects(unpack('../app', 'bin/../app'), unsafeName)
  await assert.rejects(unpack('app', '../app'), badLink)
})

test('rejects modified build inputs before passing bytes to the decompressor', async () => {
  const pin = archive('app', 'bin/app')
  pin.url = 'data:,tampered'
  await assert.rejects(
    loadArchive(pin, () => assert.fail('Unexpected decompression')),
    badDigest,
  )
})

test('checks npm tarballs against base64 SHA-512 pins', async () => {
  const pin = { url: 'data:,abc', sha512: createHash('sha512').update('abc').digest('base64') }
  assert.equal(new TextDecoder().decode(await download(pin)), 'abc')
  await assert.rejects(download({ ...pin, url: 'data:,changed' }), badDigest)
})
