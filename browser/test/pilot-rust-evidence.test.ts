import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { deflateSync } from 'node:zlib'

import { buildTarget } from '../loader/direct-target.ts'
import { rustBuild, rustEvidence } from '../pilot/rust-evidence.ts'

const example = '{"packages":[{"name":"app","version":"1.0.0"}]}'
const invalid = /Invalid .*ELF/u
const missing = /No .*\.dep-v0/u
const malformed = /Invalid .*\.dep-v0/u
const tooLarge = /32 MiB/u

// Put the section table after the contents, as in a linked executable. Leave
// unrelated program bytes between the header and the section names.
function elf(payload: Uint8Array, wide = true) {
  const names = new TextEncoder().encode('\0.shstrtab\0.dep-v0\0')
  const stride = wide ? 64 : 40
  const offset = wide ? 24 : 16
  const table = 4096 + names.length + payload.length
  const bytes = new Uint8Array(table + 3 * stride)
  const view = new DataView(bytes.buffer)
  // ELF64 little-endian or ELF32 big-endian. All offsets fit in the low word.
  bytes.set([0x7f, 69, 76, 70, wide ? 2 : 1, wide ? 1 : 2, 1])
  view.setUint16(16, 3, wide)
  view.setUint32(20, 1, wide)
  view.setUint32(wide ? 40 : 32, table, wide)
  view.setUint16(wide ? 52 : 40, wide ? 64 : 52, wide)
  view.setUint16(wide ? 58 : 46, stride, wide)
  view.setUint16(wide ? 60 : 48, 3, wide)
  view.setUint16(wide ? 62 : 50, 1, wide)
  function section(index: number, name: number, type: number, start: number, data: Uint8Array) {
    const base = table + index * stride
    view.setUint32(base, name, wide)
    view.setUint32(base + 4, type, wide)
    view.setUint32(base + offset, start, wide)
    view.setUint32(base + offset + (wide ? 8 : 4), data.length, wide)
    bytes.set(data, start)
  }
  section(1, 1, 3, 4096, names)
  section(2, 11, 1, 4096 + names.length, payload)
  return bytes
}

test('reads only ELF metadata and keeps local, Git and build crates like the CLI', async () => {
  const payload = deflateSync(
    JSON.stringify({
      packages: [
        { name: 'app', version: '1.0.0', source: 'local', root: true },
        { name: 'fork', version: '2.0.0+fork', source: 'git' },
        { name: 'cc', version: '1.2.3', source: 'crates.io', kind: 'build' },
        { name: 'incomplete' },
        { name: '', version: '1.0.0' },
      ],
    }),
  )
  const file = new Blob([elf(payload)])
  const slice = file.slice.bind(file)
  file.slice = (start = 0, end = file.size) => {
    assert.ok(end <= 64 || start >= 4096, 'read unrelated program data')
    return slice(start, end)
  }
  file.arrayBuffer = async () => {
    throw new Error('read the entire executable')
  }
  assert.deepEqual(await rustEvidence(file), {
    packages: [
      { name: 'app', version: '1.0.0', registry: false },
      { name: 'fork', version: '2.0.0+fork', registry: false },
      { name: 'cc', version: '1.2.3', registry: true },
    ],
    digest: createHash('sha256').update(payload).digest('hex'),
  })
})

test('follows big-endian ELF32 section offsets', async () => {
  const { packages } = await rustEvidence(new Blob([elf(deflateSync(example), false)]))
  assert.deepEqual(packages, [{ name: 'app', version: '1.0.0', registry: false }])
})

test('rejects invalid ELF ranges, missing evidence and corrupt metadata', async () => {
  const bytes = elf(deflateSync(example))
  await assert.rejects(rustEvidence(new Blob(['Cargo.lock'])), invalid)
  await assert.rejects(rustEvidence(new Blob([bytes.subarray(0, -1)])), invalid)
  await assert.rejects(rustEvidence(new Blob([elf(new Uint8Array([1]))])), malformed)
  await assert.rejects(rustEvidence(new Blob([elf(deflateSync('{"packages":123}'))])), malformed)
  // Rename the section to .dep-v1.
  bytes[4096 + 17] = 49
  await assert.rejects(rustEvidence(new Blob([bytes])), missing)
})

test('bounds inflated metadata even when the compressed section is small', async () => {
  const data = deflateSync(`${example}${' '.repeat(32 * 1024 ** 2)}`)
  await assert.rejects(rustEvidence(new Blob([elf(data)])), tooLarge)
})

test('saved runtime SBOM retains local and Git crates without querying them on OSV', async () => {
  const crates = [
    { name: 'my-app', version: '1.0.0', source: 'local' },
    { name: 'fork', version: '3.0.0', source: 'git' },
    { name: 'cc', version: '1.2.3', source: 'crates.io', kind: 'build' },
  ]
  const file = new File([elf(deflateSync(JSON.stringify({ packages: crates })))], 'app')
  const result = await rustBuild(file, () => {})
  const { repository, packages, document } = await buildTarget('rust-app', result)
  assert.equal(repository.images[0]?.components, 3)
  assert.equal(repository.images[0].unmatched, 2)
  assert.equal(repository.lockfiles.collected, false)
  assert.ok(JSON.stringify(document).includes('my-app'))
  assert.ok(JSON.stringify(document).includes('fork'))
  assert.deepEqual(
    packages.map((pkg) => pkg.purl),
    ['pkg:cargo/cc@1.2.3'],
  )
})

test('combines duplicate crate sources like the CLI while keeping distinct versions', async () => {
  const crates = [
    { name: 'shared', version: '1.2.3', source: 'git' },
    { name: 'shared', version: '1.2.3', source: 'crates.io' },
    { name: 'shared', version: '1.2.4', source: 'local' },
  ]
  const file = new Blob([elf(deflateSync(JSON.stringify({ packages: crates })))])
  const { packages } = await rustEvidence(file)
  assert.deepEqual(packages, [
    { name: 'shared', version: '1.2.3', registry: true },
    { name: 'shared', version: '1.2.4', registry: false },
  ])
})
