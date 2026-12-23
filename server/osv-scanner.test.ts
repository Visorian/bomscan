import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterAll, beforeAll, expect, it } from 'vitest'

import { findingsOf } from '../packages/matching/src/osv-findings.ts'
import { recordedAdvisories, writeAdvisoryDatabase } from './osv-offline.ts'
import {
  matchFiles,
  OSV_SCANNER,
  osvScannerRelease,
  provideOsvScanner,
  scanLockfile,
} from './osv-scanner.ts'

const RELEASES = `https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER.version}`

/** A stand-in release binary: a script that reports the pinned version, as the real one does. */
const RELEASE_BINARY = `#!/bin/sh\necho 'osv-scanner version: ${OSV_SCANNER.version}'\n`
const RELEASE_SHA256 = createHash('sha256').update(RELEASE_BINARY).digest('hex')

const tools = fileURLToPath(new URL('../.data/tools', import.meta.url))

let work = ''
let origin = ''
let downloads = 0
const server = createServer((_request, response) => {
  downloads += 1
  response.end(RELEASE_BINARY)
})

beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), 'bomscan-osv-scanner-test-'))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  origin = `http://127.0.0.1:${String(typeof address === 'object' && address !== null ? address.port : 0)}`
})

afterAll(async () => {
  server.close()
  await once(server, 'close')
  await rm(work, { force: true, recursive: true })
})

it.each([
  { arch: 'x64', asset: 'osv-scanner_linux_amd64', sha256: OSV_SCANNER.linux.x64.sha256 },
  { arch: 'arm64', asset: 'osv-scanner_linux_arm64', sha256: OSV_SCANNER.linux.arm64.sha256 },
])(
  'selects the $asset release binary and its checksum on linux/$arch',
  ({ arch, asset, sha256 }) => {
    expect(osvScannerRelease('linux', arch)).toStrictEqual({ sha256, url: `${RELEASES}/${asset}` })
  },
)

it.each([
  ['darwin', 'arm64'],
  ['linux', 'riscv64'],
  ['win32', 'x64'],
])('refuses %s/%s, naming both Linux architectures and the override', (platform, arch) => {
  expect(() => osvScannerRelease(platform, arch)).toThrow(
    `bomscan pins osv-scanner ${OSV_SCANNER.version} for linux/amd64 and linux/arm64 only, not ${platform}/${arch}. Set BOMSCAN_OSV_SCANNER to an osv-scanner ${OSV_SCANNER.version} binary`,
  )
})

it('replaces a cached binary with another checksum without running it, then reuses the download', async () => {
  const directory = join(work, 'cached')
  const target = join(directory, `osv-scanner-${OSV_SCANNER.version}`)
  const ran = join(work, 'stale-binary-ran')
  await provideOsvScanner(directory, '', { sha256: RELEASE_SHA256, url: origin })
  await writeFile(
    target,
    `#!/bin/sh\ntouch '${ran}'\necho 'osv-scanner version: ${OSV_SCANNER.version}'\n`,
  )
  downloads = 0

  await expect(
    provideOsvScanner(directory, '', { sha256: RELEASE_SHA256, url: origin }),
  ).resolves.toStrictEqual({ path: target })
  expect(existsSync(ran)).toBe(false)
  await expect(readFile(target, 'utf8')).resolves.toBe(RELEASE_BINARY)
  expect(downloads).toBe(1)

  await provideOsvScanner(directory, '', { sha256: RELEASE_SHA256, url: origin })
  expect(downloads).toBe(1)
})

it('rejects a download whose checksum is not the pinned one and caches nothing', async () => {
  const directory = join(work, 'mismatch')
  const pinned = OSV_SCANNER.linux.arm64.sha256
  await expect(provideOsvScanner(directory, '', { sha256: pinned, url: origin })).rejects.toThrow(
    `The downloaded osv-scanner has checksum ${RELEASE_SHA256}, not the pinned one.`,
  )
  expect(existsSync(join(directory, `osv-scanner-${OSV_SCANNER.version}`))).toBe(false)
})

/** Yarn Berry lockfile entries: each entry's descriptors, and the package it resolves to. */
const berry = (
  [
    ['minimatch@npm:latest', 'minimatch', '10.2.5'],
    ['@babel/core@npm:next', '@babel/core', '8.0.0'],
    ['node-gyp@npm:7-next', 'node-gyp', '7.0.0'],
    ['node-fetch@npm:cjs, node-fetch@npm:v2', 'node-fetch', '2.6.7'],
    ['semver@npm:^7.0.0, semver@npm:latest', 'semver', '7.7.0'],
    ['chokidar@npm:2.1.8-no-fsevents.3', 'chokidar', '2.1.8-no-fsevents.3'],
    // Aliases, which the scanner names after the package they install.
    ['brace@npm:brace-expansion@^5.0.0', 'brace-expansion', '5.0.9'],
    ['lru@npm:lru-cache', 'lru-cache', '11.0.0'],
    ['types@npm:@types/node@latest', '@types/node', '24.0.0'],
  ] as const
).map(([descriptors, name, version]) => ({
  entry: `"${descriptors}":\n  version: ${version}\n  resolution: "${name}@npm:${version}"\n  languageName: node\n  linkType: hard\n`,
  installed: `${name}@${version}`,
}))
const berryLock = ['__metadata:\n  version: 8\n', ...berry.map(({ entry }) => entry)].join('\n')
const classicLock = `# yarn lockfile v1


lru@npm:lru-cache:
  version "11.0.0"
  resolved "https://registry.yarnpkg.com/lru-cache/-/lru-cache-11.0.0.tgz#abc"

node-gyp@latest:
  version "13.0.2"
  resolved "https://registry.yarnpkg.com/node-gyp/-/node-gyp-13.0.2.tgz#def"
`

it('names yarn.lock packages locked by a dist-tag after the package, and aliases after their target', async () => {
  const scanner = await provideOsvScanner(tools)
  const scan = async (content: string): Promise<string[]> =>
    (await scanLockfile(scanner, 'app/yarn.lock', content)).map(
      ({ name, version }) => `${name}@${version}`,
    )
  const installed = berry.map((entry) => entry.installed).toSorted()
  expect((await scan(berryLock)).toSorted()).toStrictEqual(installed)
  expect((await scan(berryLock.replaceAll('\n', '\r\n'))).toSorted()).toStrictEqual(installed)
  expect((await scan(classicLock)).toSorted()).toStrictEqual([
    'lru-cache@11.0.0',
    'node-gyp@13.0.2',
  ])
}, 300_000)

it('changes only the entries locked by a dist-tag in the yarn.lock the scanner reads', async () => {
  const recorded = new URL('fixtures/inventory/verdaccio/build/yarn.lock.fixture', import.meta.url)
  const versions = ['1', '1.x', '1.2.3', '1.2.3-rc.1', 'v1.2.3', '1 || 2', '1.2.3 - 2', '^1.2.3']
  const ordinary = versions.map(
    (range) => `"semver@npm:${range}":\n  version: 1.2.3\n  resolution: "semver@npm:1.2.3"\n`,
  )
  const lock = [await readFile(recorded, 'utf8'), ...ordinary].join('\n')
  // A stand-in scanner that keeps the file it is given last.
  const copy = join(work, 'scanned-yarn.lock')
  const path = join(work, 'copying-scanner')
  const script = `#!/bin/sh\nfor last; do :; done\ncp "\${last#--lockfile=:}" '${copy}'\necho '{}'\n`
  await writeFile(path, script, { mode: 0o700 })
  const changes = async (): Promise<string[]> => {
    const lines = lock.split('\n')
    return (await readFile(copy, 'utf8')).split('\n').filter((line, index) => line !== lines[index])
  }
  await scanLockfile({ path }, 'yarn.lock', lock)
  await expect(changes()).resolves.toStrictEqual(['"node-fetch@cjs":', '"node-gyp@latest":'])
  await rm(copy)
  await matchFiles({ path }, [{ content: lock, path: 'yarn.lock' }])
  await expect(changes()).resolves.toStrictEqual(['"node-fetch@cjs":', '"node-gyp@latest":'])
})

it('matches the advisories of a yarn.lock package locked by a dist-tag', async () => {
  const advisoryDatabase = join(work, 'osv')
  const { ecosystems, records } = await recordedAdvisories()
  await writeAdvisoryDatabase(advisoryDatabase, records, ecosystems)
  const output = await matchFiles({ ...(await provideOsvScanner(tools)), advisoryDatabase }, [
    { content: berryLock, path: 'lockfiles/yarn.lock' },
  ])
  const found = findingsOf(output, (path) => ({ kind: 'lockfile', path, scope: null }))
  expect(
    found.map(({ advisory, name, version }) => `${advisory} ${name}@${version}`).toSorted(),
  ).toStrictEqual([
    'GHSA-6j4f-fj2g-mc7p brace-expansion@5.0.9',
    'GHSA-g3hv-75wg-m249 minimatch@10.2.5',
    'GHSA-q2hr-2g5m-vwhr brace-expansion@5.0.9',
    'GHSA-qhr7-859c-m2p7 brace-expansion@5.0.9',
  ])
}, 300_000)
