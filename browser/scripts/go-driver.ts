import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// A single cmd/go instance exclusively owns the in-memory filesystem and cache.
// The js/wasm port does not implement file locks.
const locks = `package filelock

type lockType int8
const (
  readLock = iota + 1
  writeLock
)
func lock(File, lockType) error { return nil }
func unlock(File) error { return nil }
`

const cpus = 'runtime.GOMAXPROCS(0)'
// Wasm always reports a single CPU, which cmd/go also uses to bound its module
// requests. Those wait on the network, so let them overlap.
const queue = `max(${cpus}, 16)`

const patches: [name: string, from: string, to: string][] = [
  // js/wasm reports no file types with a directory listing, so os.ReadDir calls
  // lstat for every entry. readdirTypes marks a directory with a final slash.
  ['syscall/fs_js.go', 'fsCall("readdir", path)', 'fsCall("readdirTypes", path)'],
  [
    'syscall/fs_js.go',
    'l := 2 + len(entry)',
    `kind := byte(0)
    if last := len(entry) - 1; entry[last] == '/' { kind, entry = 1, entry[:last] }
    l := 3 + len(entry)`,
  ],
  ['syscall/fs_js.go', 'copy(buf[2:], entry)', 'copy(buf[2:], entry)\n\t\tbuf[l-1] = kind'],
  [
    'os/dirent_js.go',
    'unsafe.Offsetof(syscall.Dirent{}.Name)), true',
    'unsafe.Offsetof(syscall.Dirent{}.Name)) - 1, true',
  ],
  [
    'os/dirent_js.go',
    'return ^FileMode(0) // unknown',
    'if buf[len(buf)-1] == 1 { return ModeDir }\n\treturn 0',
  ],
  // DataOffset reads the local header of each entry. Let JavaScript do that.
  [
    'archive/zip/reader.go',
    'func (f *File) DataOffset() (',
    'func (f *File) HeaderOffset() int64 { return f.headerOffset }\n\nfunc (f *File) DataOffset() (',
  ],
  ['cmd/go/internal/load/pkg.go', cpus, queue],
  ['cmd/go/internal/modload/buildlist.go', cpus, queue],
  ['cmd/go/internal/modload/load.go', cpus, queue],
  // cmd/go asks the proxy for the commit time of one module after another.
  // The build list already has canonical versions and the scan omits times.
  [
    'cmd/go/internal/modload/build.go',
    'if q, err := Query(',
    'if rs != nil {\n} else if q, err := Query(',
  ],
  // Large module ZIPs redirect to storage that browsers cannot read. Keep
  // cmd/go's normal checksum checks and reconstruct only a ZIP lost to a
  // transport error.
  [
    'cmd/go/internal/modfetch/proxy.go',
    'path := "@v/" + encVer + ".zip"\n\tbody, redactedURL, err := p.getBody(ctx, path)\n\tif err != nil {',
    `path := "@v/" + encVer + ".zip"
  body, redactedURL, err := p.getBody(ctx, path)
  if err != nil {
    var transport *url.Error
    if errors.As(err, &transport) {
      return p.originZip(ctx, dst, version, err)
    }`,
  ],
  [
    'cmd/vendor/golang.org/x/mod/sumdb/dirhash/hash.go',
    'func HashZip(zipfile string, hash Hash) (string, error) {',
    `func HashZip(zipfile string, _ Hash) (string, error) { return hashNative(zipfile) }

func hashZip(zipfile string, hash Hash) (string, error) {`,
  ],
  // The download path has already verified the full ZIP against go.sum.
  // Keep Unzip's checks on paths, collisions and sizes, then register the
  // compressed slices instead of copying every target's sources into RAM.
  ['cmd/vendor/golang.org/x/mod/zip/zip.go', 'import (', 'import (\n"syscall/js"'],
  [
    'cmd/vendor/golang.org/x/mod/zip/zip.go',
    'dst := filepath.Join(dir, name)',
    `dst := filepath.Join(dir, name)
    if zf.Method == zip.Deflate || zf.Method == zip.Store {
      mounted := js.Global().Get("fs").Call(
        "mountZip", zipFile, dst, zf.HeaderOffset(), zf.CompressedSize64, zf.UncompressedSize64, zf.Method == zip.Deflate,
      )
      if !mounted.Bool() {
        return fmt.Errorf("cannot mount module file %s", name)
      }
      continue
    }`,
  ],
]
// Commands are listed without modules. Still apply ignore directives in go.mod,
// which Go 1.25 added.
const ignore: (typeof patches)[number] = [
  'cmd/go/internal/search/search.go',
  'm.MatchDirs(nil)',
  'm.MatchDirs([]string{base.Cwd()})',
]
const beforeIgnore = /^go1\.(?:\d|1\d|2[0-4])\b/u
const additions = {
  'cmd/go/internal/modfetch/bomscan_js.go': 'go-origin.go',
  'cmd/vendor/golang.org/x/mod/sumdb/dirhash/bomscan_js.go': 'go-dirhash.go',
}

function sourceOverlay(temp: string, src: string): Record<string, string> {
  // Let the browser supply User-Agent. Go 1.27 sets it explicitly, which
  // makes WebKit preflight a header the Go module proxy does not allow.
  const http = 'cmd/go/internal/web/http.go'
  const web = readFileSync(join(src, http), 'utf8').replace(
    'req.Header.Set("User-Agent", userAgent)',
    '',
  )
  if (web.includes('"User-Agent"')) {
    throw new Error('Unrecognized Go SDK User-Agent handling.')
  }
  const files = new Map([[http, web]])
  const version = readFileSync(join(src, '../VERSION'), 'utf8')
  const applied = beforeIgnore.test(version) ? patches : [...patches, ignore]
  for (const [name, from, to] of applied) {
    const body = files.get(name) ?? readFileSync(join(src, name), 'utf8')
    if (!body.includes(from)) {
      throw new Error(`Unrecognized Go SDK source in ${name}.`)
    }
    files.set(name, body.replaceAll(from, to))
  }
  files.set('cmd/go/internal/lockedfile/internal/filelock/filelock_other.go', locks)
  const overlay: Record<string, string> = {}
  for (const [name, script] of Object.entries(additions)) {
    overlay[join(src, name)] = fileURLToPath(new URL(script, import.meta.url))
  }
  for (const [name, body] of files) {
    const patched = join(temp, name.replaceAll('/', '-'))
    writeFileSync(patched, body)
    overlay[join(src, name)] = patched
  }
  return overlay
}

function buildCommand(out: string, root: string) {
  const temp = mkdtempSync('/tmp/bomscan-go-driver.')
  try {
    const overlay = join(temp, 'overlay.json')
    writeFileSync(overlay, JSON.stringify({ Replace: sourceOverlay(temp, join(root, 'src')) }))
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
  const script = fileURLToPath(new URL('go-std.go', import.meta.url))
  const std = execFileSync(join(root, 'bin/go'), ['run', script, root], {
    cwd: root,
    env: { ...process.env, CGO_ENABLED: '0', GOTOOLCHAIN: 'local' },
    maxBuffer: 16 * 1024 ** 2,
  })
  writeFileSync(join(out, 'std.tar.gz'), std)
}
