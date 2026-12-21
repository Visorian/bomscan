import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { engineVersion } from '../../tools/engine-version.ts'
import { prepareDriver } from './go-driver.ts'

const repository = fileURLToPath(new URL('../..', import.meta.url))
const cwd = join(repository, 'engine')

const release = /^1\.\d+\.\d+$/u

// Resolve via Go's toolchain selector. Build each set outside the engine module
// so its go directive cannot cause a different SDK to build the tools.
function toolchain(requested = '') {
  const [id = '', root = ''] = execFileSync('go', ['env', 'GOVERSION', 'GOROOT'], {
    cwd,
    encoding: 'utf8',
    env: requested ? { ...process.env, GOTOOLCHAIN: `go${requested}` } : process.env,
  })
    .trim()
    .split('\n')
  const version = id.slice(2)
  if (
    !id.startsWith('go') ||
    !root ||
    !release.test(version) ||
    (requested && requested !== version)
  ) {
    throw new Error(`Unexpected Go SDK ${id} for ${requested || 'default'}.`)
  }
  return { version, root }
}

export function buildToolchains(out: string): void {
  const extra = process.env['BOMSCAN_GO_TOOLCHAINS']?.trim() ?? ''
  const requested = extra ? extra.split(',').map((item) => item.trim()) : []
  if (requested.some((version) => !release.test(version))) {
    throw new Error('BOMSCAN_GO_TOOLCHAINS requires comma-separated Go releases in 1.x.y format.')
  }
  const current = toolchain()
  const versions = [...new Set([current.version, ...requested])]
  for (const version of versions) {
    const primary = version === current.version
    const dir = primary ? out : join(out, 'go', version)
    const { root } = primary ? current : toolchain(version)
    mkdirSync(dir, { recursive: true })
    prepareDriver(dir, root)
    // Keep repeated fixture builds writable even when the SDK is read-only.
    writeFileSync(join(dir, 'wasm_exec.js'), readFileSync(join(root, 'lib/wasm/wasm_exec.js')))
  }
  writeFileSync(
    join(out, 'go-versions.json'),
    JSON.stringify({ default: current.version, versions }),
  )
}

export function buildScanner(out: string): void {
  execFileSync(
    'go',
    [
      'build',
      '-trimpath',
      '-buildvcs=false',
      '-ldflags',
      `-s -w -X main.version=${engineVersion(repository)}`,
      '-o',
      join(out, 'pilot.wasm'),
      './cmd/bomscan-pilot',
    ],
    { cwd, env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' } },
  )
}
