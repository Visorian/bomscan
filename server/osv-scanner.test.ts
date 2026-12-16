import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterAll, beforeAll, expect, it } from 'vitest'

import { OSV_SCANNER, osvScannerRelease, provideOsvScanner } from './osv-scanner.ts'

const RELEASES = `https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER.version}`

/** A stand-in release binary: a script that reports the pinned version, as the real one does. */
const RELEASE_BINARY = `#!/bin/sh\necho 'osv-scanner version: ${OSV_SCANNER.version}'\n`
const RELEASE_SHA256 = createHash('sha256').update(RELEASE_BINARY).digest('hex')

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
