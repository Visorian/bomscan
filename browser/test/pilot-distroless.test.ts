import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { commonFiles } from '../pilot/distroless-config.ts'
import { debMember, staticTarget, sourceRevision, staticPackages } from '../pilot/distroless.ts'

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
    "//common:passwd",
    "//common:home",
    "//common:group",
    "//common:tmp",
    ":nsswitch",
    "//common:os_release_" + distro,
    "//common:cacerts_" + distro + "_" + arch,
],`
const common = `deb_derived_package(
    name = "locale_%s_%s" % (distro, arch),
    package = "unused",
)
deb_derived_package(
    name = "cacerts_%s_%s" % (distro, arch),
    package = "ca-certificates",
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
  record('ca-certificates'),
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
      ['ca-certificates', 'all'],
    ],
  )
})

const select = (packages: typeof rows) =>
  staticPackages('debian42', config, recipe, common, { packages })
const invalid = /Invalid Debian lock entry/u
const missing = /Missing or ambiguous Distroless/u
const unsupported = /Expected a static Distroless base/u
const badArchive = /Missing Debian data archive/u
const unsupportedRecipe = /Unsupported Distroless/u

test('never emits a partial inventory for an unrecognized runtime layer or certificate filter', () => {
  const extra = recipe.replace('":nsswitch",', '":nsswitch",\n    "//other:extra",')
  assert.throws(
    () => staticPackages('debian42', config, extra, common, { packages: rows }),
    unsupportedRecipe,
  )
  const filtered = `${common}\nBLOCKED_CA_CERTIFICATES = ["disabled.crt"]`
  assert.throws(
    () => staticPackages('debian42', config, recipe, filtered, { packages: rows }),
    unsupportedRecipe,
  )
})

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

test('rejects unsupported image tags and extra runtime commands before downloading', () => {
  const plan = {
    base: 'gcr.io/distroless/static-debian42:debug',
    binary: '/app',
    packages: [],
    links: [],
    upgrade: false,
  }
  assert.throws(() => staticTarget(plan), unsupported)
  assert.throws(
    () => staticTarget({ ...plan, base: 'gcr.io/distroless/static-debian42', upgrade: true }),
    unsupported,
  )
})

function member(name: string, body: string) {
  return `${name.padEnd(48)}${String(body.length).padEnd(10)}\`\n${body}${body.length % 2 ? '\n' : ''}`
}

test('reads the metadata and payload of a Debian archive and respects odd member padding and bounds', () => {
  const data = new TextEncoder().encode(
    [
      '!<arch>\n',
      member('control.tar.xz', 'odd'),
      member('data.tar.xz', 'contents'),
      member('another', 'ignored'),
    ].join(''),
  )
  assert.equal(new TextDecoder().decode(debMember(data, 'control')), 'odd')
  assert.equal(new TextDecoder().decode(debMember(data, 'data')), 'contents')
  assert.throws(() => debMember(data.subarray(0, 136), 'data'), badArchive)
  assert.throws(() => debMember(data.subarray(8), 'data'), badArchive)
})

const variables = `USER = 4242
OS_RELEASE = dict(
    ID = "debian",
    VERSION = "{VERSION} ({CODENAME})",
)`
const accounts = `passwd(
    entries = [
        {"username": "app", "uid": USER, "gid": USER, "password": "x", "gecos": ["app"], "home": "/srv/app", "shell": "/bin/false"},
    ],
)
group(
    entries = [
        {"name": "app", "password": "x", "gid": USER, # service
        },
    ],
)
home(
    dirs = [
        {"home": "/srv/app", "mode": 750, "uid": USER, "gid": USER},
    ],
)`
const badHome = /Invalid Distroless home/u

const releaseRule = `    os_release(
        name = "os_release_%s" % dist,
    )`
const defaults = `${accounts}\n${releaseRule}`

test('derives file contents, modes and numeric owners from common rules', () => {
  assert.deepEqual(commonFiles(defaults, variables, '42', 'demo'), {
    passwd: 'app:x:4242:4242:app:/srv/app:/bin/false\n',
    group: 'app:x:4242:\n',
    homes: ['/srv/app', '750', '4242:4242'],
    release: 'ID="debian"\nVERSION="42 (demo)"\n',
    releaseMode: '0555',
  })
  assert.throws(
    () => commonFiles(defaults.replaceAll('/srv/app', '/../escape'), variables, '42', 'demo'),
    badHome,
  )
  assert.throws(() => commonFiles(defaults.replace('750', '888'), variables, '42', 'demo'), badHome)
})

test('requires a release rule before applying its default permissions', () => {
  assert.throws(() => commonFiles(accounts, variables, '42', 'demo'))
})

test('honors an explicit os-release mode without borrowing one from a different rule', () => {
  const override = `    os_release(
        name = "os_release_%s" % dist,
        mode = "0644",
    )`
  assert.equal(commonFiles(`${accounts}\n${override}`, variables, '42', 'demo').releaseMode, '0644')
})
