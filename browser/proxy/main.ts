/*
 * Starts the Wisp proxy on loopback for a loader page: `bun run proxy`, with `--origin` for each
 * page origin that may use it and `--port` for the port.
 */
import { parseArgs } from 'node:util'

import { allows } from './allowlist.ts'
import { serveWisp } from './wisp.ts'

const DEFAULT_PORT = 8791
const DEFAULT_ORIGINS = [
  'http://localhost:8790',
  'https://symmetrical-barnacle-mk2prwp.pages.github.io',
]

function fail(message: string): never {
  process.stderr.write(`bomscan proxy: ${message}\n`)
  process.exit(2)
}

function originOf(value: string): string {
  try {
    const { origin } = new URL(value)
    if (origin === value) {
      return origin
    }
  } catch {
    // Reported below with the value.
  }
  return fail(`--origin ${value} is not an origin such as https://example.com`)
}

const { values } = parseArgs({
  options: {
    origin: { multiple: true, type: 'string' },
    port: { type: 'string' },
  },
})
const port = Number(values.port ?? DEFAULT_PORT)
if (!Number.isInteger(port) || port < 1 || port > 65_535) {
  fail(`--port must be a port from 1 to 65535, got ${values.port ?? ''}`)
}
const origins = (values.origin ?? DEFAULT_ORIGINS).map((value) => originOf(value))
const proxy = serveWisp({
  allows,
  log: (line) => {
    process.stdout.write(`${new Date().toISOString()} ${line}\n`)
  },
  origins,
  port,
})
process.stdout.write(`bomscan proxy: ${proxy.url} for ${origins.join(', ')}\n`)
async function stop(): Promise<void> {
  await proxy.stop()
  process.exit(0)
}
process.once('SIGINT', () => {
  void stop()
})
process.once('SIGTERM', () => {
  void stop()
})
