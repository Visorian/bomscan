import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { engineVersion } from '../../tools/engine-version.ts'
import { prepareDriver } from './go-driver.ts'

const repository = fileURLToPath(new URL('../..', import.meta.url))
const cwd = join(repository, 'engine')

function wasm(out: string, name: string, pkg: string, flags: string, root?: string): void {
  execFileSync(
    root === undefined ? 'go' : join(root, 'bin/go'),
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
    {
      cwd: root ?? cwd,
      env: {
        ...process.env,
        GOOS: 'js',
        GOARCH: 'wasm',
        CGO_ENABLED: '0',
        ...(root === undefined ? {} : { GOROOT: root, GOTOOLCHAIN: 'local' }),
      },
    },
  )
}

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
    for (const tool of ['asm', 'compile', 'pack', 'link']) {
      wasm(dir, tool, `cmd/${tool}`, '', root)
    }
    prepareDriver(dir, root)
    copyFileSync(join(root, 'lib/wasm/wasm_exec.js'), join(dir, 'wasm_exec.js'))
  }
  writeFileSync(
    join(out, 'go-versions.json'),
    JSON.stringify({ default: current.version, versions }),
  )
}

export function buildScanner(out: string): void {
  wasm(out, 'pilot', './cmd/bomscan-pilot', `-X main.version=${engineVersion(repository)}`)
}
