import { test } from 'bun:test'
import assert from 'node:assert/strict'

import {
  debData,
  distrolessInventory,
  sourceRevision,
  staticPackages,
} from '../pilot/distroless.ts'

const noRevision = /No common Distroless source tag/u

test('requires a revision shared by the same variant of the index and amd64 image', () => {
  const first = '1'.repeat(40)
  const second = '2'.repeat(40)
  const tags = [first, `nonroot-${second}`, 'latest']
  const platforms = [`amd64-${first}`, `nonroot-amd64-${second}`, 'nonroot-amd64']
  assert.equal(sourceRevision('latest', tags, platforms), first)
  assert.equal(sourceRevision('nonroot', tags, platforms), second)
  assert.throws(() => sourceRevision('nonroot', tags, [`nonroot-amd64-${first}`]), noRevision)
})

const config = `STATIC_PACKAGES = {
  "debian42": ["base-files", "extra",],
  "debian43": ["other"],
}`
const recipe = `tars = [
    deb.package(arch, distro, pkg)
    for pkg in packages
] + [
    "//common:rootfs",
    "//common:certs_" + distro + "_" + arch,
],`
const common = `deb_derived_package(
    name = "locale_%s_%s" % (distro, arch),
    package = "unused",
)
deb_derived_package(
    name = "certs_%s_%s" % (distro, arch),
    package = "certificates",
)`

function record(name: string, arch = 'amd64') {
  return {
    arch,
    name,
    version: '4.1+update1',
    sha256: 'a'.repeat(64),
    urls: [
      `https://snapshot.debian.org/archive/debian/20261002T000000Z/pool/main/a/${name}/${name}_4.1+update1_${name === 'base-files' ? arch : 'all'}.deb`,
    ],
  }
}
const rows = [
  record('extra'),
  record('base-files'),
  record('certificates'),
  record('unused'),
  record('base-files', 'arm64'),
]

test('selects only the static distribution and its referenced derived packages on amd64', () => {
  const list = staticPackages('debian42', config, recipe, common, { packages: rows })
  assert.deepEqual(
    list.map(({ name, arch }) => [name, arch]),
    [
      ['base-files', 'amd64'],
      ['extra', 'all'],
      ['certificates', 'all'],
    ],
  )
})

const select = (packages: typeof rows) =>
  staticPackages('debian42', config, recipe, common, { packages })
const invalid = /Invalid Debian lock entry/u
const missing = /Missing or ambiguous Distroless/u
const unsupported = /Expected a static Distroless base/u
const badArchive = /Missing Debian data archive/u

test('rejects incomplete or ambiguous declarations and inconsistent lock records', () => {
  assert.throws(() => select(rows.slice(1)), missing)
  assert.throws(() => select([...rows, record('extra')]), missing)
  assert.throws(() => select([{ ...record('extra'), sha256: 'bad' }, ...rows.slice(1)]), invalid)
  assert.throws(() => select([{ ...record('extra'), version: '0' }, ...rows.slice(1)]), invalid)
  assert.throws(
    () => select([{ ...record('extra'), urls: ['https://example.org/pkg.deb'] }, ...rows.slice(1)]),
    invalid,
  )
  assert.throws(() => staticPackages('debian42', config, recipe, '', { packages: rows }), missing)
})

test('does not request metadata for an unsupported image tag or extra runtime commands', async () => {
  const plan = {
    base: 'gcr.io/distroless/static-debian42:debug',
    binary: '/app',
    packages: [],
    links: [],
    upgrade: false,
  }
  const input = new File([], 'app')
  await assert.rejects(
    distrolessInventory(plan, 'app', new Uint8Array(), input, () => {}),
    unsupported,
  )
  await assert.rejects(
    distrolessInventory(
      { ...plan, base: 'gcr.io/distroless/static-debian42', upgrade: true },
      'app',
      new Uint8Array(),
      input,
      () => {},
    ),
    unsupported,
  )
})

function member(name: string, body: string) {
  return `${name.padEnd(48)}${String(body.length).padEnd(10)}\`\n${body}${body.length % 2 ? '\n' : ''}`
}

test('reads only the payload of a Debian archive and respects odd member padding and bounds', () => {
  const data = new TextEncoder().encode(
    [
      '!<arch>\n',
      member('control.tar.xz', 'odd'),
      member('data.tar.xz', 'contents'),
      member('another', 'ignored'),
    ].join(''),
  )
  assert.equal(new TextDecoder().decode(debData(data)), 'contents')
  assert.throws(() => debData(data.subarray(0, 136)), badArchive)
  assert.throws(() => debData(data.subarray(8)), badArchive)
})
