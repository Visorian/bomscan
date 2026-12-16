/*
 * `bun run build:engine`: builds engine/bin/bomscan-engine, stamped with `git describe` against the
 * nearest `v*` tag limited to engine/ (see engine-version.ts).
 * `--platform` puts a Linux dashboard engine in engine/bin/linux-<arch>/bomscan-engine,
 * leaving the native one in place. For the arm64 guest it also records its
 * SHA-256 and version beside it in bomscan-engine.json, which engine-vm requires: an arm64 binary
 * can't run on the host that builds it to report its own version.
 */
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { engineVersion } from './engine-version.ts'

const engine = fileURLToPath(new URL('../engine', import.meta.url))
const version = engineVersion(fileURLToPath(new URL('..', import.meta.url)))
const args = process.argv.slice(2)
const platform = args[1]
if (
  args.length > 0 &&
  (args.length !== 2 ||
    args[0] !== '--platform' ||
    (platform !== 'linux/arm64' && platform !== 'linux/amd64'))
) {
  throw new Error('Usage: bun run build:engine [--platform linux/arm64|linux/amd64]')
}
const arch = platform?.slice('linux/'.length)
const output = arch === undefined ? 'bin/bomscan-engine' : `bin/linux-${arch}/bomscan-engine`
const status = await new Promise<number | null>((resolve, reject) => {
  const child = spawn(
    'go',
    [
      'build',
      '-trimpath',
      '-buildvcs=false',
      '-ldflags',
      `${arch === undefined ? '' : '-s -w '}-X main.version=${version}`,
      '-o',
      output,
      './cmd/bomscan-engine',
    ],
    {
      cwd: engine,
      env: {
        ...process.env,
        CGO_ENABLED: '0',
        ...(arch === undefined ? {} : { GOARCH: arch, GOOS: 'linux' }),
        ...(arch === 'amd64' ? { GOAMD64: 'v1' } : {}),
        ...(arch === 'arm64' ? { GOARM64: 'v8.0' } : {}),
      },
      stdio: 'inherit',
    },
  )
  child.once('error', reject)
  child.once('exit', resolve)
})
if (status !== 0) {
  throw new Error(`Engine build failed with exit code ${String(status)}.`)
}
if (arch === 'arm64') {
  const binary = join(engine, output)
  const sha256 = createHash('sha256')
    .update(await readFile(binary))
    .digest('hex')
  await writeFile(
    `${binary}.json`,
    `${JSON.stringify({ platform: 'linux/arm64', sha256, version }, null, 2)}\n`,
  )
}
