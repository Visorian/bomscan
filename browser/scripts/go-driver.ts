import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'

import { originOverlay } from './go-origin.ts'
import { vcsOverlay } from './go-vcs.ts'

// A single cmd/go instance exclusively owns the in-memory filesystem and cache.
// js/wasm has neither file locks nor subprocesses to query "compile -V=full".
const locks = `package filelock

type lockType int8
const (
  readLock = iota + 1
  writeLock
)
func lock(File, lockType) error { return nil }
func unlock(File) error { return nil }
`

function buildCommand(out: string, root: string) {
  const temp = mkdtempSync('/tmp/bomscan-go-driver.')
  try {
    const base = join(root, 'src/cmd/go/internal')
    const source = join(base, 'work/buildid.go')
    const body = readFileSync(source, 'utf8')
    const target = 'func (b *Builder) toolID(name string) string {'
    if (!body.includes(target)) {
      throw new Error('Unrecognized Go SDK toolID implementation.')
    }
    const patched = body
      .replace('import (', 'import (\n"runtime"')
      .replace(target, `${target}\nif cfg.BuildN {return name+" version "+runtime.Version()}`)
    // Let the browser supply User-Agent. Go 1.27 sets it explicitly, which
    // makes WebKit preflight a header the Go module proxy does not allow.
    const http = join(base, 'web/http.go')
    const web = readFileSync(http, 'utf8').replace('req.Header.Set("User-Agent", userAgent)', '')
    if (web.includes('"User-Agent"')) {
      throw new Error('Unrecognized Go SDK User-Agent handling.')
    }
    const webFile = join(temp, 'http.go')
    writeFileSync(webFile, web)
    const lockFile = join(temp, 'filelock_other.go')
    const buildIDFile = join(temp, 'buildid.go')
    writeFileSync(lockFile, locks)
    writeFileSync(buildIDFile, patched)
    const overlay = join(temp, 'overlay.json')
    writeFileSync(
      overlay,
      JSON.stringify({
        Replace: {
          ...originOverlay(temp, base),
          ...vcsOverlay(temp, base),
          [http]: webFile,
          [source]: buildIDFile,
          [join(base, 'lockedfile/internal/filelock/filelock_other.go')]: lockFile,
        },
      }),
    )
    execFileSync(
      join(root, 'bin/go'),
      [
        'build',
        '-trimpath',
        '-overlay',
        overlay,
        '-ldflags=-s -w',
        '-o',
        join(out, 'go.wasm'),
        'cmd/go',
      ],
      {
        cwd: root,
        env: {
          ...process.env,
          GOOS: 'js',
          GOARCH: 'wasm',
          CGO_ENABLED: '0',
          GOROOT: root,
          GOTOOLCHAIN: 'local',
          // Downloaded Go SDKs live under the default module cache, where go
          // rejects overlays. This stdlib-only build needs no cached modules.
          GOMODCACHE: join(temp, 'modcache'),
        },
      },
    )
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}

/** Package the SDK, independent of any repository a user will later choose. */
export function prepareDriver(out: string, root: string): void {
  buildCommand(out, root)
  const files = new Map<string, string>()
  function collect(dir: string) {
    for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
      const path = join(dir, entry.name)
      if (path === 'src/cmd' || entry.name === 'testdata' || entry.name.endsWith('_test.go')) {
        continue
      }
      if (entry.isDirectory()) {
        collect(path)
      } else if (entry.isFile()) {
        files.set(`/g/${path}`, readFileSync(join(root, path)).toString('base64'))
      }
    }
  }
  collect('src')
  collect('pkg/include')
  files.set('/g/go.env', readFileSync(join(root, 'go.env')).toString('base64'))
  writeFileSync(join(out, 'std.json.gz'), gzipSync(JSON.stringify(Object.fromEntries(files))))
}
