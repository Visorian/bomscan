/*
 * Builds the static site into browser/dist: the loader, the service worker, the kernel and the
 * Debian image engine-vm/pins.json pins, each checked against its SHA-256 before it is served, and
 * the Linux downloads. The browser guest uses the arm64 dashboard archive.
 * Needs the root install to build dist/.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, cp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { basename, dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

import { engineVersion } from '../../tools/engine-version.ts'

const browser = fileURLToPath(new URL('..', import.meta.url))
const repository = join(browser, '..')
const out = join(browser, 'dist')
const cache = join(browser, '.cache')
const sdk = join(browser, 'node_modules', 'unkernel')
const RELEASES = 'https://github.com/pithings/unkernel/releases/download'
const BUN_RELEASES = 'https://github.com/oven-sh/bun/releases/download'
const PACKAGE_MANAGER = /^bun@(?<version>\S+)$/u

function fail(message: string): never {
  process.stderr.write(`browser build: ${message}\n`)
  process.exit(1)
}

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

function fields(value: unknown, what: string): ReadonlyMap<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return fail(`${what} is not a JSON object`)
  }
  return new Map(Object.entries(value))
}

function list(value: unknown, what: string): unknown[] {
  return Array.isArray(value) ? value : fail(`${what} is not a JSON array`)
}

function text(map: ReadonlyMap<string, unknown>, key: string, what: string): string {
  const value = map.get(key)
  return typeof value === 'string' && value !== '' ? value : fail(`${what} has no ${key}`)
}

async function jsonFile(path: string): Promise<ReadonlyMap<string, unknown>> {
  const parsed: unknown = JSON.parse(await readFile(path, 'utf8'))
  return fields(parsed, path)
}

async function download(url: string): Promise<Uint8Array> {
  const response = await fetch(url)
  if (!response.ok) {
    return fail(`GET ${url} answered ${String(response.status)}`)
  }
  return new Uint8Array(await response.arrayBuffer())
}

/** The pinned kernel from the SDK package, after checking the SDK's version and its SHA-256. */
async function kernel(pins: ReadonlyMap<string, unknown>): Promise<Uint8Array> {
  const version = text(await jsonFile(join(sdk, 'package.json')), 'version', 'unkernel')
  if (version !== text(pins, 'unkernel', 'engine-vm/pins.json')) {
    fail(
      `browser/ has unkernel ${version}; engine-vm/pins.json pins ${String(pins.get('unkernel'))}`,
    )
  }
  const bytes = new Uint8Array(await readFile(join(sdk, 'dist', 'unkernel.wasm')))
  const digest = sha256(bytes)
  if (digest !== text(pins, 'kernelSha256', 'engine-vm/pins.json')) {
    fail(`the SDK's unkernel.wasm has SHA-256 ${digest}, not the pinned one`)
  }
  return bytes
}

/**
 * The pinned Debian image from the release of the pinned SDK, after checking that the release's
 * distros.json lists it with the pinned SHA-256, and that the bytes have it. A checked download is
 * kept in browser/.cache. Null means the published image already has the pinned digest.
 */
async function distro(pins: ReadonlyMap<string, unknown>): Promise<Uint8Array | null> {
  const pin = fields(pins.get('distro'), 'engine-vm/pins.json distro')
  const [name, image, expected] = ['name', 'image', 'sha256'].map((key) =>
    text(pin, key, 'engine-vm/pins.json distro'),
  )
  const release = `${RELEASES}/v${text(pins, 'unkernel', 'engine-vm/pins.json')}`
  const index = fields(
    JSON.parse(new TextDecoder().decode(await download(`${release}/distros.json`))),
    'distros.json',
  )
  const listed = list(index.get('distros'), 'distros.json distros')
    .map((entry) => fields(entry, 'a distros.json entry'))
    .find((entry) => entry.get('name') === name)
  if (listed === undefined) {
    return fail(`the release's distros.json has no ${name ?? ''} image`)
  }
  if (listed.get('sha256') !== expected || listed.get('image') !== image) {
    fail(
      `the release's distros.json lists ${String(listed.get('image'))} with SHA-256 ${String(listed.get('sha256'))}, not the pinned image`,
    )
  }
  const filename = `${image ?? ''}.erofs`
  const published = await readFile(join(out, 'distros', filename)).catch(() => null)
  if (published !== null && sha256(published) === expected) {
    return null
  }
  const cached = join(cache, filename)
  const kept = await readFile(cached).catch(() => null)
  if (kept !== null && sha256(kept) === expected) {
    return new Uint8Array(kept)
  }
  const bytes = await download(`${release}/${text(listed, 'file', 'the distros.json entry')}`)
  const digest = sha256(bytes)
  if (digest !== expected) {
    fail(`the downloaded ${image ?? ''} has SHA-256 ${digest}, not the pinned one`)
  }
  await mkdir(cache, { recursive: true })
  await writeFile(cached, bytes)
  return bytes
}

/** The guest's Bun: the version `packageManager` names, which browser/pins.json must pin. */
async function bunPin(): Promise<{ version: string; url: string; sha256: string }> {
  const manager = text(
    await jsonFile(join(repository, 'package.json')),
    'packageManager',
    'package.json',
  )
  const version =
    PACKAGE_MANAGER.exec(manager)?.groups?.['version'] ??
    fail(`packageManager is ${manager}, not bun@<version>`)
  const pin = fields(
    (await jsonFile(join(browser, 'pins.json'))).get('bun'),
    'browser/pins.json bun',
  )
  if (text(pin, 'version', 'browser/pins.json bun') !== version) {
    fail(
      `packageManager names Bun ${version}; browser/pins.json pins ${String(pin.get('version'))}`,
    )
  }
  return {
    sha256: text(pin, 'sha256', 'browser/pins.json bun'),
    url: `${BUN_RELEASES}/bun-v${version}/${text(pin, 'asset', 'browser/pins.json bun')}`,
    version,
  }
}

/** Files below `directory`, relative to the repository, without tests and test fixtures. */
async function filesBelow(directory: string): Promise<string[]> {
  const entries = await readdir(join(repository, directory), {
    recursive: true,
    withFileTypes: true,
  })
  return entries
    .filter((entry) => entry.isFile())
    .map((entry) => relative(repository, join(entry.parentPath, entry.name)))
    .filter((path) => !path.endsWith('.test.ts') && !path.startsWith('server/fixtures/'))
}

/**
 * The dashboard runs server/ and shared/, executes the bundled engine, and serves dist/.
 * Hash the paths and contents so a rebuild of the same sources keeps the version.
 */
async function bundle(arch: 'amd64' | 'arm64'): Promise<{
  directory: string
  tar: Uint8Array
  version: string
}> {
  const paths = [
    'LICENSE',
    'bun.lock',
    'bunfig.toml',
    'package.json',
    'src/assets/fonts/atkinson-hyperlegible-mono-OFL.txt',
    'src/assets/fonts/atkinson-hyperlegible-next-OFL.txt',
    'tools/syft.json',
    ...(await filesBelow('dist')),
    ...(await filesBelow('server')),
    ...(await filesBelow('shared')),
  ].toSorted()
  const files: Record<string, Uint8Array> = {}
  const listing = await Promise.all(
    paths.map(async (path) => {
      const bytes = new Uint8Array(await readFile(join(repository, path)))
      files[path] = bytes
      return `${path}\0${sha256(bytes)}\n`
    }),
  )
  const engine = 'engine/bin/bomscan-engine'
  files[engine] = new Uint8Array(
    await readFile(join(repository, `engine/bin/linux-${arch}/bomscan-engine`)),
  )
  listing.push(`${engine}\0${sha256(files[engine])}\n`)
  return {
    directory: `app/linux-${arch}`,
    tar: gzipSync(await new Bun.Archive(files).bytes()),
    version: sha256(new TextEncoder().encode(listing.join(''))),
  }
}

async function bundleScript(
  entry: string,
  format: 'esm' | 'iife',
  name: string,
  define: Record<string, string>,
  target: 'browser' | 'bun' = 'browser',
): Promise<void> {
  const result = await Bun.build({
    define,
    entrypoints: [join(browser, entry)],
    format,
    minify: target === 'browser',
    naming: name,
    outdir: out,
    target,
  })
  const problems = result.logs.filter((log) => log.level === 'error' || log.level === 'warning')
  if (!result.success || problems.length > 0) {
    fail(`bundling ${entry}: ${problems.map((log) => log.message).join('; ')}`)
  }
}

async function place(path: string, bytes: Uint8Array | string): Promise<void> {
  const target = join(out, path)
  await mkdir(dirname(target), { recursive: true })
  await writeFile(target, bytes)
}

// Keep the worker's JS bridge paired with the Go toolchain that built the cataloger.
async function buildArchiveScanner(): Promise<void> {
  const cwd = join(repository, 'engine')
  const root = spawnSync('go', ['env', 'GOROOT'], { cwd, encoding: 'utf8' })
  if (root.status !== 0) {
    fail('go env GOROOT failed')
  }
  const built = spawnSync(
    'go',
    [
      'build',
      '-trimpath',
      '-buildvcs=false',
      '-ldflags',
      `-s -w -X main.version=${engineVersion(repository)}`,
      '-o',
      join(out, 'catalog.wasm'),
      './cmd/bomscan-browser',
    ],
    {
      cwd,
      stdio: 'inherit',
      env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' },
    },
  )
  if (built.status !== 0) {
    fail('Could not build the browser cataloger')
  }
  await copyFile(join(root.stdout.trim(), 'lib/wasm/wasm_exec.js'), join(out, 'wasm_exec.js'))
  const modules = ['github.com/google/go-containerregistry', 'github.com/klauspost/compress']
  await Promise.all(
    modules.map(async (module) => {
      const directory = spawnSync('go', ['list', '-m', '-f', '{{.Dir}}', module], {
        cwd,
        encoding: 'utf8',
      })
      if (directory.status !== 0 || directory.stdout.trim() === '') {
        fail(`Could not locate the license for ${module}`)
      }
      const license = join(directory.stdout.trim(), 'LICENSE')
      await place(`licenses/${basename(module)}.txt`, await readFile(license))
    }),
  )
}

const pins = await jsonFile(join(repository, 'engine-vm', 'pins.json'))
const distroPin = fields(pins.get('distro'), 'engine-vm/pins.json distro')
const [kernelBytes, distroBytes, bun] = await Promise.all([kernel(pins), distro(pins), bunPin()])
for (const args of [
  ['build'],
  ['build', '--mode', 'pages', '--base', './', '--outDir', 'browser/.cache/dashboard'],
  ['build:engine', '--platform', 'linux/arm64'],
  ['build:engine', '--platform', 'linux/amd64'],
]) {
  const built = spawnSync('bun', ['run', ...args], { cwd: repository, stdio: 'inherit' })
  if (built.status !== 0) {
    fail(`bun run ${args.join(' ')} failed`)
  }
}
const notice = await readFile(join(browser, 'NOTICE.md'), 'utf8')
const stale = [
  text(pins, 'unkernel', 'engine-vm/pins.json'),
  text(pins, 'kernelSha256', 'engine-vm/pins.json'),
  text(distroPin, 'image', 'engine-vm/pins.json distro'),
  text(distroPin, 'sha256', 'engine-vm/pins.json distro'),
  bun.version,
].filter((pinned) => !notice.includes(pinned))
if (stale.length > 0) {
  fail(`browser/NOTICE.md doesn't name the pinned ${stale.join(', ')}`)
}
const [app, x64] = await Promise.all([bundle('arm64'), bundle('amd64')])
const dashboard = 'bomscan-dashboard.tar.gz'
const info = {
  bun,
  bundle: {
    path: `./${app.directory}/${dashboard}?v=${app.version.slice(0, 16)}`,
    sha256: sha256(app.tar),
    version: app.version,
  },
  distro: {
    image: text(distroPin, 'image', 'engine-vm/pins.json distro'),
    path: `./distros/${text(distroPin, 'image', 'engine-vm/pins.json distro')}.erofs`,
    sha256: text(distroPin, 'sha256', 'engine-vm/pins.json distro'),
  },
  kernel: { path: './unkernel.wasm', sha256: text(pins, 'kernelSha256', 'engine-vm/pins.json') },
  sdk: text(pins, 'unkernel', 'engine-vm/pins.json'),
}

// Running browser guests read Debian in ranges. Rewriting identical bytes changes the
// local server's ETag and causes an I/O error on the next range request.
if (distroBytes === null) {
  const entries = (await readdir(out)).filter((entry) => entry !== 'distros')
  await Promise.all(
    entries.map(async (entry) => {
      await rm(join(out, entry), { recursive: true })
    }),
  )
} else {
  await rm(out, { force: true, recursive: true })
  await place(info.distro.path, distroBytes)
}
await place(info.kernel.path, kernelBytes)
await Promise.all(
  [app, x64].flatMap(({ directory, tar }) => [
    place(`${directory}/${dashboard}`, tar),
    place(`${directory}/SHA256SUMS`, `${sha256(tar)}  ${dashboard}\n`),
  ]),
)
await bundleScript('loader/main.ts', 'esm', 'loader.js', {
  BOMSCAN_BUILD: JSON.stringify(info),
  BOMSCAN_GITHUB_CLIENT_ID: JSON.stringify(process.env['BOMSCAN_GITHUB_CLIENT_ID']?.trim() ?? ''),
})
await bundleScript('sw/sw.ts', 'iife', 'sw.js', {})
const pages = join(cache, 'dashboard')
await copyFile(join(pages, 'index.html'), join(out, 'demo.html'))
await cp(join(pages, 'assets'), join(out, 'assets'), { recursive: true })
// Keep previously shared scan links on the single dashboard.
await place(
  'scan.html',
  '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=./demo.html#findings"><a href="./demo.html#findings">Open Findings</a>',
)
await cp(join(browser, 'public'), out, { recursive: true })
await copyFile(join(browser, 'loader', 'landing.html'), join(out, 'index.html'))
await copyFile(join(browser, 'loader', 'landing.css'), join(out, 'landing.css'))
await bundleScript('loader/landing.ts', 'esm', 'landing.js', {})
await buildArchiveScanner()
await bundleScript('loader/archive.ts', 'iife', 'archive.js', {})
await bundleScript('proxy/main.ts', 'esm', 'bomscan-proxy.js', {}, 'bun')
const fonts = join(repository, 'src', 'assets', 'fonts')
await Promise.all(
  ['atkinson-hyperlegible-next', 'atkinson-hyperlegible-mono'].map(async (name) => {
    await copyFile(join(fonts, `${name}.woff2`), join(out, `${name}.woff2`))
    await place(`licenses/${name}-OFL.txt`, await readFile(join(fonts, `${name}-OFL.txt`)))
  }),
)
// The demo imports this sample as a CoreDNS inventory. Keep its public filename.
await copyFile(join(browser, 'fixtures', 'coredns.cdx.json.fixture'), join(out, 'coredns.cdx.json'))
await Promise.all(
  ['catalog-comparison', 'source-comparison', 'mailpit', 'umami'].map(async (name) => {
    await copyFile(
      join(repository, 'validation', 'public', `${name}.json`),
      join(out, `${name}.json`),
    )
  }),
)
await place('licenses/NOTICE.md', notice)
await Promise.all(
  ['THIRD-PARTY.md', 'LICENSE', 'LICENSE-MIT'].map(async (name) => {
    await place(`licenses/unkernel/${name}`, await readFile(join(sdk, name)))
  }),
)
await place('build.json', `${JSON.stringify(info, null, 2)}\n`)
process.stdout.write(
  `browser build: ${relative(repository, out)} with bundle ${app.version.slice(0, 16)} (${String(app.tar.length)} bytes), ${info.distro.image}, unkernel ${info.sdk}\n`,
)
