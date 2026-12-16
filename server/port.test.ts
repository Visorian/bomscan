import { execFileSync, spawnSync } from 'node:child_process'
import { readdir, rm } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

import { expect, it } from 'vitest'

import { listenPort } from './port.ts'

it('defaults an unset PORT to 3000 and accepts every numeric form of a port from 1 to 65535', () => {
  expect(listenPort()).toBe(3000)
  expect(['1', '4173', '65535', '1e3'].map((value) => listenPort(value))).toStrictEqual([
    1, 4173, 65_535, 1000,
  ])
})

it.each(['', ' ', 'abc', '0', '-1', '1.5', '65536', 'Infinity'])(
  'rejects PORT=%j with the given value and the valid range',
  (value) => {
    expect(() => listenPort(value)).toThrow(
      `PORT must be an integer from 1 to 65535, got ${JSON.stringify(value)}.`,
    )
  },
)

it.each([
  { flags: [], script: 'dev' },
  { flags: ['--production'], script: 'start' },
])(
  'stops the $script server on an invalid PORT before it creates anything',
  async ({ flags }) => {
    const directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-port-test.XXXXXX'], {
      encoding: 'utf8',
    }).trim()
    try {
      const result = spawnSync(
        process.execPath,
        [fileURLToPath(new URL('index.ts', import.meta.url)), ...flags],
        // A server that starts anyway is stopped instead of blocking the run.
        { cwd: directory, encoding: 'utf8', env: { ...process.env, PORT: 'abc' }, timeout: 30_000 },
      )
      expect(result.status).toBe(1)
      expect(result.stderr).toContain('PORT must be an integer from 1 to 65535, got "abc".')
      await expect(readdir(directory)).resolves.toStrictEqual([])
    } finally {
      await rm(directory, { force: true, recursive: true })
    }
  },
  // Starting the server takes several seconds on a busy host.
  60_000,
)
