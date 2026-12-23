import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { gzipSync } from 'node:zlib'

import { MemoryFs } from 'unkernel/web'

import { unpackPackage } from '../pilot/npm-archive.ts'

const encoder = new TextEncoder()
const tooLarge = /too large/u
const unsupported = /Unsupported npm tar entry/u

function entry(name: string, content: string, type = '0', magic = 'ustar\u000000') {
  const header = new Uint8Array(512)
  function field(start: number, value: string) {
    header.set(encoder.encode(value), start)
  }
  field(0, name)
  field(100, '0000755\0')
  field(124, `${content.length.toString(8).padStart(11, '0')}\0`)
  field(148, ' '.repeat(8))
  field(156, type)
  field(257, magic)
  field(
    148,
    `${header
      .reduce((sum, byte) => sum + byte, 0)
      .toString(8)
      .padStart(6, '0')}\0 `,
  )
  const body = new Uint8Array(Math.ceil(content.length / 512) * 512)
  body.set(encoder.encode(content))
  return [header, body]
}

function archive(...entries: Uint8Array[][]) {
  return new Uint8Array(gzipSync(Buffer.concat([...entries.flat(), new Uint8Array(1024)])))
}

test('unpacks the tar formats and the gzip padding found on npm', async () => {
  const long = `package/${'deep/'.repeat(30)}file.js`
  const bytes = archive(
    entry('pax_global_header', '20 comment=abcdefghi\n', 'g'),
    entry('package/', '', '5'),
    entry('package/index.js', 'index'),
    entry('package/link', '', '2'),
    entry('package/v7.js', 'old', '\0', ''),
    entry('././@LongLink', `${long}\0`, 'L', 'ustar  \0'),
    entry('package/short', 'long', '0', 'ustar  \0'),
  )
  const padded = new Uint8Array(bytes.length + 700)
  padded.set(bytes)
  for (const data of [bytes, padded]) {
    const source = new MemoryFs()
    // oxlint-disable-next-line no-await-in-loop -- each archive uses its own file system.
    await unpackPackage(data, ['a', 'b'], source)
    assert.equal(source.readText('a/index.js'), 'index')
    assert.equal(source.readText('b/v7.js'), 'old')
    assert.equal(source.readText(`a/${long.slice('package/'.length)}`), 'long')
  }
})

test('rejects truncated archives, oversized packages and paths outside the package', async () => {
  const bytes = archive(entry('package/index.js', 'index'))
  await assert.rejects(unpackPackage(bytes.slice(0, -9), ['a'], new MemoryFs()))
  await assert.rejects(
    unpackPackage(bytes, ['a'], new MemoryFs(), () => {
      throw new Error('too large')
    }),
    tooLarge,
  )
  await assert.rejects(
    unpackPackage(archive(entry('package/../../x', 'x')), ['a'], new MemoryFs()),
    unsupported,
  )
})
