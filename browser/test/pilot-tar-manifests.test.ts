import { test } from 'bun:test'
import assert from 'node:assert/strict'

import {
  extractTarPackageJsons,
  extractUncompressedTarEntries,
  packGzipTar,
  packTar,
} from '../pilot/tar-manifests.ts'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

const sizeLimitError = /exceeds size limit/u
const archiveLimitError = /The archive exceeds/u
const invalidPathError = /Invalid tar path/u
const truncatedError = /Truncated tar archive/u

test('round-trips short, PAX long (>100 bytes), and non-ASCII UTF-8 tar paths', () => {
  const longPath =
    'app/node_modules/@scope/very-long-package-name-segment/node_modules/nested-dependency-name/subdirectory/package.json'
  const utf8Path =
    'app/node_modules/café-über-résumé-very-long-unicode-package-name-for-pax-length-verification/package.json'
  assert.ok(encoder.encode(longPath).length > 100)
  assert.ok(encoder.encode(utf8Path).length > 100)

  const archive = packTar([
    { path: 'app/package.json', bytes: encoder.encode('{"name":"root","version":"1.0.0"}') },
    { path: longPath, bytes: encoder.encode('{"name":"nested","version":"2.0.0"}') },
    { path: utf8Path, bytes: encoder.encode('{"name":"utf8","version":"3.0.0"}') },
  ])
  const extracted = extractUncompressedTarEntries(archive)
  assert.equal(extracted.size, 3)
  assert.equal(
    decoder.decode(extracted.get('app/package.json')),
    '{"name":"root","version":"1.0.0"}',
  )
  assert.equal(decoder.decode(extracted.get(longPath)), '{"name":"nested","version":"2.0.0"}')
  assert.equal(decoder.decode(extracted.get(utf8Path)), '{"name":"utf8","version":"3.0.0"}')
})

test('streams gzipped npm tarballs, extracts nested package.json files and skips large non-manifests', async () => {
  const payload = new Uint8Array(256 * 1024).fill(0x42)
  const tgz = await packGzipTar([
    {
      path: 'package/package.json',
      bytes: encoder.encode('{"name":"fast-uri","version":"3.1.0"}'),
    },
    { path: 'package/native.node', bytes: payload },
    {
      path: 'package/benchmark/package.json',
      bytes: encoder.encode('{"name":"benchmark","version":"1.0.0"}'),
    },
    { path: 'package/lib/index.js', bytes: encoder.encode('export const ok = true\n') },
  ])

  const manifests = await extractTarPackageJsons(tgz)
  assert.deepEqual([...manifests.keys()].toSorted(), ['benchmark/package.json', 'package.json'])
  assert.equal(
    decoder.decode(manifests.get('benchmark/package.json')),
    '{"name":"benchmark","version":"1.0.0"}',
  )

  // Decompression size bound rejects archives exceeding maxBytes while streaming.
  await assert.rejects(extractTarPackageJsons(tgz, { maxBytes: 32 * 1024 }), sizeLimitError)
})

test('rejects unsafe tar paths and truncated archives', () => {
  assert.throws(
    () => packTar([{ path: '../escape/package.json', bytes: encoder.encode('{}') }]),
    invalidPathError,
  )
  assert.throws(
    () => packTar([{ path: '/abs/package.json', bytes: encoder.encode('{}') }]),
    invalidPathError,
  )
  const valid = packTar([{ path: 'package.json', bytes: encoder.encode('{"name":"a"}') }])
  assert.throws(() => extractUncompressedTarEntries(valid.subarray(0, 600)), truncatedError)
})

test('counts headers, long paths and padding towards the size limit of an archive', () => {
  const entries = [
    { path: 'a', bytes: new Uint8Array(1) },
    { path: 'b'.repeat(101), bytes: new Uint8Array(513) },
  ]
  const { length } = packTar(entries)
  assert.equal(packTar(entries, length).length, length)
  assert.throws(() => packTar(entries, length - 1), archiveLimitError)
})
