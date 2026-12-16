import { lstatSync } from 'node:fs'
import { rm, truncate, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

import type { Settings } from './config.ts'

/** Called under setup.lock. The SDK cannot discard blocks the guest frees. */
async function cacheImage({ state, scratchBytes, cacheMaxBytes }: Settings): Promise<string> {
  const path = join(state, 'cache.img')
  const image = lstatSync(path, { throwIfNoEntry: false })
  if (image !== undefined) {
    if (image.isFile() && image.size === scratchBytes && image.blocks * 512 <= cacheMaxBytes) {
      return path
    }
    await rm(path)
  }
  await writeFile(path, '', { flag: 'wx', mode: 0o600 })
  await truncate(path, scratchBytes)
  return path
}

export { cacheImage }
