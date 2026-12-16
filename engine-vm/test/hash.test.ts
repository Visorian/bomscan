import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, stat, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterEach, beforeEach, expect, test, vi } from 'vitest'

import { engineVersion, hashedFile, identities, settings } from '../src/config.ts'
import { PLACE_TOOL } from '../src/vm.ts'

let state = ''
let engine = ''

beforeEach(async () => {
  state = await mkdtemp(join(tmpdir(), 'bomscan-engine-vm-test-'))
  engine = join(state, 'engine')
  await writeFile(engine, 'first')
})

afterEach(async () => {
  vi.unstubAllEnvs()
  await rm(state, { force: true, recursive: true })
})

function digest(data: string): string {
  return createHash('sha256').update(data).digest('hex')
}

test('runtime omits absent Syft but rejects a missing or unverified configured binary', async () => {
  vi.stubEnv('BOMSCAN_VM_ENGINE', engine)
  vi.stubEnv('BOMSCAN_VM_DIR', state)
  await writeFile(
    `${engine}.json`,
    JSON.stringify({ platform: 'linux/arm64', sha256: digest('first'), version: '1' }),
  )
  vi.stubEnv('BOMSCAN_VM_SYFT', '')
  const runtime = await identities(settings())
  expect(runtime).not.toHaveProperty('syft')
  vi.stubEnv('BOMSCAN_VM_SYFT', join(state, 'missing'))
  await expect(identities(settings())).rejects.toMatchObject({ code: 'ENOENT' })
  vi.stubEnv('BOMSCAN_VM_SYFT', engine)
  await expect(identities(settings())).rejects.toThrow('pinned arm64 Syft')
})

test('a hit skips reading the engine but still checks the current build record', async () => {
  const config = { ...settings(), engine, state }
  const record = async (sha256: string): Promise<void> => {
    await writeFile(
      `${engine}.json`,
      JSON.stringify({ platform: 'linux/arm64', sha256, version: '1' }),
    )
  }
  await record(digest('first'))
  // A future mtime makes a second read update atime even on relatime mounts.
  await utimes(engine, 0, new Date(Date.now() + 60_000))
  await expect(engineVersion(config)).resolves.toBe('1')
  const before = await stat(engine, { bigint: true })
  await record(digest('other'))
  await expect(engineVersion(config)).rejects.toThrow("doesn't match its build record")
  expect((await stat(engine, { bigint: true })).atimeNs).toBe(before.atimeNs)
})

test('content changes with restored mtime, size changes and corrupt entries force a fresh hash', async () => {
  const hash = async (): Promise<string> => await hashedFile(state, 'engine', engine)
  await utimes(engine, 0, 1)
  await expect(hash()).resolves.toBe(digest('first'))
  await writeFile(engine, 'other')
  await utimes(engine, 0, 1)
  await expect(hash()).resolves.toBe(digest('other'))
  await writeFile(engine, 'longer')
  await expect(hash()).resolves.toBe(digest('longer'))
  const entry = join(state, 'tool-hashes/engine.json')
  const original = await readFile(entry, 'utf8')
  await writeFile(entry, 'broken')
  await expect(hash()).resolves.toBe(digest('longer'))
  await expect(readFile(entry, 'utf8')).resolves.toBe(original)
  await utimes(engine, 0, 2)
  await expect(hash()).resolves.toBe(digest('longer'))
  await expect(readFile(entry, 'utf8')).resolves.not.toBe(original)
})

test('the guest reuses only a placed tool with matching identity and digest', async () => {
  const placed = join(state, 'placed')
  const place = (pin: string): string => {
    const result = spawnSync(
      'sh',
      ['-ec', `${PLACE_TOOL}\nplace "$@"`, 'sh', engine, placed, pin, join(state, 'marker')],
      { encoding: 'utf8' },
    )
    if (result.status !== 0) {
      throw new Error(result.stdout + result.stderr)
    }
    return result.stdout
  }
  expect(place(digest('first'))).toContain('running sha256sum')
  expect(place(digest('first'))).toContain('skipping sha256sum')
  await writeFile(placed, 'other')
  expect(place(digest('first'))).toContain('running sha256sum')
  await expect(readFile(placed, 'utf8')).resolves.toBe('first')
  expect(() => place(digest('other'))).toThrow("doesn't match its pin")
  await writeFile(engine, 'other')
  expect(place(digest('other'))).toContain('running sha256sum')
  await expect(readFile(placed, 'utf8')).resolves.toBe('other')
})
