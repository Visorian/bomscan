import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { file, link, mount, resolvePath } from '../pilot/go-fs.ts'
import type { FileData } from '../pilot/go-fs.ts'
import { zipFiles } from '../pilot/zip.ts'

type Entry = [header: number, length: number, size: number, deflated: boolean]
type Reply = (error: unknown, result: unknown) => void

declare const fs: {
  hashZip: (archive: string, entries: Entry[]) => Promise<unknown>
  mountZip: (archive: string, name: string, ...entry: Entry) => boolean
  mkdir: (path: string, mode: number, done: (error: unknown) => void) => void
  readdir: (path: string, done: Reply) => void
  readdirTypes: (path: string, done: Reply) => void
}

async function withFiles(files: Map<string, FileData>, run: () => Promise<void> | void) {
  mount(files, resolvePath, () => {
    assert.fail('Nothing writes to the console')
  })
  try {
    await run()
  } finally {
    Reflect.deleteProperty(globalThis, 'fs')
    Reflect.deleteProperty(globalThis, 'path')
  }
}

const first = new TextEncoder().encode('package demo\n'.repeat(20))
const second = new TextEncoder().encode('package other\n'.repeat(20))
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')

async function archive() {
  const zip = zipFiles()
  await zip.add(['a.go'], first)
  await zip.add(['b.go'], second)
  const bytes = zip.finish()
  const view = new DataView(bytes.buffer)
  const length = view.getUint32(18, true)
  const header = 34 + length
  const entries: [Entry, Entry] = [
    [0, length, first.length, true],
    [header, view.getUint32(header + 18, true), second.length, true],
  ]
  return { bytes, entries }
}

test('hashes the files of a module ZIP and rejects a wrong archive', async () => {
  const { bytes, entries } = await archive()
  const [a, [header, length, size]] = entries
  const changed = bytes.slice()
  changed.set([(changed.at(header + 40) ?? 0) ^ 1], header + 40)
  const files = new Map([
    ['/a.zip', file(bytes)],
    ['/changed.zip', file(changed)],
  ])
  await withFiles(files, async () => {
    assert.deepEqual(await fs.hashZip('/a.zip', entries), [sha(first), sha(second)])
    // Read the entry as stored, so that the changed byte alters only its digest.
    const stored: Entry = [header, length, length, false]
    const before = await fs.hashZip('/a.zip', [a, stored])
    const after = await fs.hashZip('/changed.zip', [a, stored])
    assert.ok(Array.isArray(before) && Array.isArray(after))
    assert.equal(after[0], before[0])
    assert.notEqual(after[1], before[1])

    assert.ok((await fs.hashZip('/a.zip', [a, [header, length, size + 1, true]])) instanceof Error)
    assert.ok((await fs.hashZip('/a.zip', [a, [header, length - 9, size, true]])) instanceof Error)
    const beyond: Entry = [header, bytes.length, bytes.length, false]
    assert.ok((await fs.hashZip('/a.zip', [a, beyond])) instanceof Error)
    assert.equal(await fs.hashZip('/a.zip', [a, [bytes.length, length, size, true]]), null)
    assert.equal(await fs.hashZip('/a.zip', [a, [header + 1, length, size, true]]), null)

    assert.equal(fs.mountZip('/a.zip', '/m/beyond.go', ...beyond), false)
    assert.equal(fs.mountZip('/a.zip', '/m/outside.go', bytes.length, length, size, true), false)
    assert.equal(fs.mountZip('/a.zip', '/m/b.go', header, length, size, true), true)
  })
})

test('readdir returns plain names and readdirTypes marks directories', async () => {
  const names: unknown[] = []
  const add = (_error: unknown, result: unknown) => {
    names.push(result)
  }
  await withFiles(new Map([['/s/main.go', file(new Uint8Array())]]), () => {
    fs.mkdir('/s/cmd', 0o755, assert.ifError)
    fs.readdir('/s', add)
    fs.readdirTypes('/s', add)
    fs.readdirTypes('/', add)
  })
  assert.deepEqual(names, [['main.go', 'cmd'], ['main.go', 'cmd/'], ['s/']])
})

test('both listings follow a link to a directory', async () => {
  const names: unknown[] = []
  const add = (error: unknown, result: unknown) => {
    names.push(error ?? result)
  }
  const files = new Map([
    ['/s/real/cmd/main.go', file(new Uint8Array())],
    ['/s/link', link('real')],
    ['/s/loop', link('loop')],
  ])
  await withFiles(files, () => {
    for (const path of ['/s/link', '/s/loop']) {
      fs.readdir(path, add)
      fs.readdirTypes(path, add)
    }
  })
  assert.deepEqual(names, [['cmd'], ['cmd/'], { code: 'ENOTDIR' }, { code: 'ENOTDIR' }])
})
