import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { file, mount, resolvePath } from '../pilot/go-fs.ts'
import { hashPool } from '../pilot/go-hash.ts'
import type { ZipEntry } from '../pilot/go-hash.ts'
import { zipFiles } from '../pilot/zip.ts'

declare const fs: Record<
  'readdir' | 'readdirTypes',
  (path: string, done: (error: unknown, names: unknown) => void) => void
> & { mkdir: (path: string, mode: number, done: (error: unknown) => void) => void }

const unexpectedSize = /Unexpected size of a compressed file/u

async function archive() {
  const contents = Array.from({ length: 12 }, () => randomBytes(1_500_000))
  const zip = zipFiles()
  for (const [index, bytes] of contents.entries()) {
    // oxlint-disable-next-line no-await-in-loop -- keep the order of the entries.
    await zip.add([`file-${String(index)}`], new Uint8Array(bytes))
  }
  const bytes = zip.finish()
  const view = new DataView(bytes.buffer)
  const headers: ZipEntry[] = []
  for (let at = 0; headers.length < contents.length;) {
    const length = view.getUint32(at + 18, true)
    headers.push([at, length, view.getUint32(at + 22, true), true])
    at += 30 + view.getUint16(at + 26, true) + length
  }
  const sums = contents.map((data) => createHash('sha256').update(data).digest('hex'))
  return { bytes, headers, sums }
}

/** Runs the check next to the bundled helper, or where that file is missing. */
async function check(bytes: Uint8Array, headers: ZipEntry[], missing = false, blocked = false) {
  const { location, Worker } = globalThis
  const out = mkdtempSync('/tmp/bomscan-go-hash-test.')
  let started = 0
  let stopped = 0
  class CountedWorker extends Worker {
    public constructor(url: string | URL, options?: WorkerOptions) {
      if (blocked) {
        throw new DOMException('Blocked', 'SecurityError')
      }
      super(url, options)
      started++
    }
    public override terminate() {
      stopped++
      super.terminate()
    }
  }
  const pool = hashPool()
  try {
    const entry = fileURLToPath(new URL('../pilot/go-hash-worker.ts', import.meta.url))
    if (!missing) {
      const options = { outdir: out, target: 'browser', format: 'esm' } as const
      assert.ok((await Bun.build({ entrypoints: [entry], ...options })).success)
    }
    Object.assign(globalThis, {
      location: pathToFileURL(join(out, 'run.js')),
      Worker: CountedWorker,
    })
    const sums = await pool.hash(bytes, headers)
    pool.close()
    return { sums, started, stopped }
  } finally {
    pool.close()
    Object.assign(globalThis, { location, Worker })
    rmSync(out, { recursive: true, force: true })
  }
}

function changed<T>(items: readonly T[], index: number, item: T): T[] {
  return items.map((value, at) => (at === index ? item : value))
}

test('splits an archive over helpers and stops them', async () => {
  const { bytes, headers, sums } = await archive()
  const result = await check(bytes, headers)
  assert.deepEqual(result.sums, sums)
  assert.ok(result.started > 1 && result.started <= 4)
  assert.equal(result.stopped, result.started)
})

test('checks the archive itself when helpers cannot start', async () => {
  const { bytes, headers, sums } = await archive()
  const missing = await check(bytes, headers, true)
  assert.ok(missing.started > 0)
  assert.deepEqual(missing.sums, sums)
  assert.deepEqual((await check(bytes, headers, false, true)).sums, sums)
})

test.each([[false], [true]])('rejects a wrong archive, without helpers: %p', async (missing) => {
  const { bytes, headers, sums } = await archive()
  const last = headers.length - 1
  const [offset, length, size] = headers[last] ?? [0, 0, 0]

  // Read the entry as stored, so that a changed byte alters only its digest.
  const stored = changed<ZipEntry>(headers, last, [offset, length, length, false])
  const copy = bytes.slice()
  copy.set([(copy.at(offset + 100) ?? 0) ^ 1], offset + 100)
  const before = (await check(bytes, stored, missing)).sums
  const after = (await check(copy, stored, missing)).sums
  assert.deepEqual(after?.slice(0, last), sums.slice(0, last))
  assert.notEqual(after.at(-1), before?.at(-1))

  const wrongSize = changed<ZipEntry>(headers, last, [offset, length, size + 1, true])
  await assert.rejects(check(bytes, wrongSize, missing), unexpectedSize)
  const beyond = changed<ZipEntry>(headers, last, [offset, bytes.length, bytes.length, false])
  await assert.rejects(check(bytes, beyond, missing), unexpectedSize)
  const outside = changed<ZipEntry>(headers, last, [bytes.length, length, size, true])
  assert.equal((await check(bytes, outside, missing)).sums, null)
})

test('readdir returns plain names and readdirTypes marks directories', () => {
  const files = new Map([['/s/main.go', file(new Uint8Array())]])
  const names: unknown[] = []
  const add = (_error: unknown, result: unknown) => {
    names.push(result)
  }
  mount(files, resolvePath, () => {
    assert.fail('Nothing writes to the console')
  })
  try {
    fs.mkdir('/s/cmd', 0o755, assert.ifError)
    fs.readdir('/s', add)
    fs.readdirTypes('/s', add)
    fs.readdirTypes('/', add)
  } finally {
    Reflect.deleteProperty(globalThis, 'fs')
    Reflect.deleteProperty(globalThis, 'path')
  }
  assert.deepEqual(names, [['main.go', 'cmd'], ['main.go', 'cmd/'], ['s/']])
})
