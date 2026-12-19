import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'

import { jobsFor } from '../pilot/go-plan.ts'

const unsupported = /Unsupported Go dry-run command/u
const missing = /missing input \/g\/pkg\/include\/missing.h/u
const noLink = /no final link step/u

test('plans a nested executable with embedded files and an assembly dependency outside the repo', () => {
  const root = execFileSync('go', ['env', 'GOROOT'], { encoding: 'utf8' }).trim()
  const temp = realpathSync(mkdtempSync('/tmp/bomscan-plan-test.'))
  try {
    const dir = join(temp, 'src')
    const module = 'modules/example.org/lib.go@v1.0.0'
    mkdirSync(join(dir, 'cmd/demo'), { recursive: true })
    mkdirSync(join(temp, module), { recursive: true })
    writeFileSync(
      join(dir, 'go.mod'),
      `module example.org/app
go 1.26.0
require example.org/lib.go v1.0.0
replace example.org/lib.go => ../${module}
`,
    )
    writeFileSync(join(temp, module, 'go.mod'), 'module example.org/lib.go\n\ngo 1.26.0\n')
    writeFileSync(join(temp, module, 'lib file.go'), 'package lib\nconst Value = 7\n')
    writeFileSync(join(temp, module, 'lib_amd64.s'), '#include "defs_amd64.h"\n')
    writeFileSync(join(temp, module, 'defs_amd64.h'), '// platform header\n')
    writeFileSync(join(dir, 'cmd/demo/message.txt'), 'hello')
    writeFileSync(
      join(dir, 'cmd/demo/main.go'),
      `package main
import _ "embed"
import "example.org/lib.go"
//go:embed message.txt
var message string
func main() { println(message,lib.Value) }
`,
    )
    const result = spawnSync(
      join(root, 'bin/go'),
      ['build', '-a', '-n', '-trimpath', '-buildvcs=false', './cmd/demo'],
      {
        cwd: dir,
        encoding: 'utf8',
        env: {
          HOME: temp,
          PATH: process.env['PATH'],
          GOOS: 'linux',
          GOARCH: 'amd64',
          CGO_ENABLED: '0',
          GOWORK: 'off',
          GOENV: 'off',
          GOPROXY: 'off',
          GOTOOLCHAIN: 'local',
          GOTELEMETRY: 'off',
        },
      },
    )
    assert.equal(result.status, 0, result.stderr)
    // Mount the same headers and assembly files the browser serves to the tools.
    const inputs = new Map<string, Uint8Array>()
    for (const [prefix, base] of [
      ['/g/src', join(root, 'src')],
      ['/g/pkg/include', join(root, 'pkg/include')],
      [`/${module}`, join(temp, module)],
    ] as const) {
      for (const path of readdirSync(base, { recursive: true, encoding: 'utf8' })) {
        if (path.endsWith('.h') || path.endsWith('.s')) {
          inputs.set(`${prefix}/${path}`, readFileSync(join(base, path)))
        }
      }
    }
    const trace = result.stderr.replaceAll(root, '/g').replaceAll(dir, '/s').replaceAll(temp, '')
    const jobs = jobsFor(trace, inputs)
    const lib = jobs.find((job) => job.pkg === 'example.org/lib.go')
    assert.ok(lib)
    assert.ok(lib.files.includes(`/${module}/lib file.go`))
    assert.ok(lib.files.includes(`/${module}/defs_amd64.h`))
    assert.equal(lib.inject[lib.id.replace('_pkg_.a', 'defs_GOARCH.h')], '// platform header\n')
    const main = jobs.find((job) => job.pkg === 'main')
    assert.ok(main)
    assert.ok(main.files.includes('/s/cmd/demo/message.txt'))
    assert.ok(main.files.includes('/s/cmd/demo/main.go'))
    assert.ok(main.files.includes(lib.id))
    const link = jobs.at(-1)
    assert.equal(link?.pkg, 'link')
    assert.ok(link.files.includes(main.id))
    assert.deepEqual(link.args.at(-1)?.[2], { GOROOT: '' })
    assert.ok(!JSON.stringify(jobs).includes('$WORK'))
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
})

test('refuses unsupported tools, unavailable assembly headers and incomplete plans', () => {
  assert.throws(() => jobsFor('/g/pkg/tool/js_wasm/cgo foo.c', new Map()), unsupported)
  assert.throws(() => jobsFor('cp /modules/src.h /s/src.h', new Map()), unsupported)
  const files = new Map([['/s/main.s', new TextEncoder().encode('#include "missing.h"')]])
  assert.throws(() => jobsFor('/g/pkg/tool/js_wasm/asm ./main.s', files), missing)
  assert.throws(() => jobsFor('', new Map()), noLink)
})
