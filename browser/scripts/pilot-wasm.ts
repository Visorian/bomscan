import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { engineVersion } from '../../tools/engine-version.ts'

const repository = fileURLToPath(new URL('../..', import.meta.url))
const cwd = join(repository, 'engine')

export function wasm(out: string, name: string, pkg: string, flags = ''): void {
  execFileSync(
    'go',
    [
      'build',
      '-trimpath',
      '-buildvcs=false',
      '-ldflags',
      `-s -w ${flags}`,
      '-o',
      join(out, `${name}.wasm`),
      pkg,
    ],
    { cwd, env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' } },
  )
}

export function buildScanner(out: string): void {
  wasm(out, 'pilot', './cmd/bomscan-pilot', `-X main.version=${engineVersion(repository)}`)
}
