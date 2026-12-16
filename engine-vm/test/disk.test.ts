import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterEach, expect, test, vi } from 'vitest'

import { settings } from '../src/config.ts'
import { cacheImage } from '../src/disk.ts'

afterEach(() => {
  vi.unstubAllEnvs()
})

test('the cache cap must be a whole number below the disk size and defaults to half a small disk', () => {
  expect(settings().cacheMaxBytes).toBe(16 * 1024 ** 3)
  vi.stubEnv('BOMSCAN_VM_SCRATCH_GIB', '16')
  expect(settings().cacheMaxBytes).toBe(8 * 1024 ** 3)
  for (const value of ['16', '17', '-1', '1.5', 'bad']) {
    vi.stubEnv('BOMSCAN_VM_CACHE_MAX_GIB', value)
    expect(settings).toThrow('BOMSCAN_VM_CACHE_MAX_GIB')
  }
  vi.stubEnv('BOMSCAN_VM_CACHE_MAX_GIB', '15')
  expect(settings().cacheMaxBytes).toBe(15 * 1024 ** 3)
})

test('a sparse cache survives at its allocation cap and resets above it or on resize', async () => {
  const state = await mkdtemp(join(tmpdir(), 'bomscan-engine-vm-test-'))
  try {
    const scratchBytes = 1024 * 1024
    const config = { ...settings(), scratchBytes, state }
    const path = await cacheImage(config)
    expect((await stat(path)).size).toBe(scratchBytes)
    await writeFile(path, 'data', { flag: 'r+' })
    const allocated = (await stat(path)).blocks * 512
    expect(allocated).toBeLessThan(scratchBytes)
    await cacheImage({ ...config, cacheMaxBytes: allocated })
    expect((await readFile(path)).toString('utf8', 0, 4)).toBe('data')
    await cacheImage({ ...config, cacheMaxBytes: allocated - 1 })
    expect((await stat(path)).blocks).toBe(0)
    await writeFile(path, 'data', { flag: 'r+' })
    await cacheImage({ ...config, scratchBytes: scratchBytes * 2 })
    await expect(stat(path)).resolves.toMatchObject({ blocks: 0, size: scratchBytes * 2 })
  } finally {
    await rm(state, { force: true, recursive: true })
  }
})
