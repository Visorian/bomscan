/*
 * `bun run inventory build|fetch [engine options]`: runs bomscan-engine with optional Syft and, when
 * BOMSCAN_CACHE_DIR is set, that cache. BOMSCAN_ENGINE_PATH and BOMSCAN_SYFT_PATH replace the
 * executables built into engine/bin and .tools.
 */
import { spawn } from 'node:child_process'
import { constants } from 'node:os'
import { fileURLToPath } from 'node:url'

import { engineEnvironment } from '../server/engine.ts'

const COMMANDS = new Set(['build', 'fetch', 'sbom', 'version', '--help', 'help'])
const USAGE_ERROR = 2
const SIGNAL_EXIT = 128
const root = fileURLToPath(new URL('..', import.meta.url))
const args = process.argv.slice(2)
const [command = ''] = args

if (!COMMANDS.has(command)) {
  console.error('Usage: bun run inventory build|fetch|sbom [engine options]')
  process.exit(USAGE_ERROR)
}
if (command === 'build' || command === 'fetch' || command === 'sbom') {
  args.splice(1, 0, '--syft', process.env['BOMSCAN_SYFT_PATH'] ?? `${root}.tools/syft`)
  const cache = process.env['BOMSCAN_CACHE_DIR']
  if (cache !== undefined) {
    args.splice(1, 0, '--cache', cache)
  }
}
const child = spawn(
  process.env['BOMSCAN_ENGINE_PATH'] ?? `${root}engine/bin/bomscan-engine`,
  args,
  {
    env: engineEnvironment(),
    stdio: 'inherit',
  },
)
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    child.kill(signal)
  })
}
child.once('error', (error) => {
  console.error(error.message)
  process.exitCode = 1
})
child.once('exit', (code, signal) => {
  // A child stopped by a signal exits as a shell reports it: 128 plus the signal number.
  process.exitCode = code ?? SIGNAL_EXIT + (signal === null ? 0 : constants.signals[signal])
})
