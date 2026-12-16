import { readFile } from 'node:fs/promises'

import { expect, test } from 'vitest'

import { pins } from '../src/config.ts'

test.each(['engine-vm', 'browser'])('%s installs the pinned unkernel SDK', async (directory) => {
  const manifest = await readFile(
    new URL(`../../${directory}/package.json`, import.meta.url),
    'utf8',
  )
  expect(JSON.parse(manifest)).toMatchObject({
    dependencies: { unkernel: (await pins()).unkernel },
  })
})
