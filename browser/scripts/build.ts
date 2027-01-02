/*
 * Builds the static site into browser/dist: the landing page, the dashboard, the kernel, checked
 * against the SHA-256 engine-vm/pins.json pins, and the Linux dashboard archives.
 * Needs the root install to build dist/.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, cp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { basename, dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

import { engineVersion } from '../../tools/engine-version.ts'
import { bundleSite } from './bundle.ts'
import { withFooter } from './footer.ts'

const browser = fileURLToPath(new URL('..', import.meta.url))
const repository = join(browser, '..')
const out = join(browser, 'dist')
const cache = join(browser, '.cache')
const sdk = join(browser, 'node_modules', 'unkernel')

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

function text(map: ReadonlyMap<string, unknown>, key: string, what: string): string {
  const value = map.get(key)
  return typeof value === 'string' && value !== '' ? value : fail(`${what} has no ${key}`)
}

async function jsonFile(path: string): Promise<ReadonlyMap<string, unknown>> {
  const parsed: unknown = JSON.parse(await readFile(path, 'utf8'))
  return fields(parsed, path)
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
 * The dashboard runs server/, shared/ and packages/, executes the bundled engine, and serves dist/.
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
    ...(await filesBelow('packages')),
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
const kernelBytes = await kernel(pins)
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
].filter((pinned) => !notice.includes(pinned))
if (stale.length > 0) {
  fail(`browser/NOTICE.md doesn't name the pinned ${stale.join(', ')}`)
}
const [app, x64] = await Promise.all([bundle('arm64'), bundle('amd64')])
const dashboard = 'bomscan-dashboard.tar.gz'

await rm(out, { force: true, recursive: true })
await place('unkernel.wasm', kernelBytes)
await Promise.all(
  [app, x64].flatMap(({ directory, tar }) => [
    place(`${directory}/${dashboard}`, tar),
    place(`${directory}/SHA256SUMS`, `${sha256(tar)}  ${dashboard}\n`),
  ]),
)
await bundleSite(out)
const pages = join(cache, 'dashboard')
// The hosted UI can change between engine releases. Stamp only the two Pages documents.
const description = spawnSync(
  'git',
  [
    'describe',
    '--tags',
    '--first-parent',
    '--match',
    'v[0-9]*.[0-9]*.[0-9]*',
    '--always',
    '--long',
    '--abbrev=40',
  ],
  {
    cwd: repository,
    encoding: 'utf8',
    env: { ...process.env, GIT_CEILING_DIRECTORIES: dirname(repository) },
  },
)
const revision = description.status === 0 ? description.stdout.trim() : ''
await place(
  'index.html',
  withFooter(await readFile(join(browser, 'loader', 'landing.html'), 'utf8'), revision),
)
await place('demo.html', withFooter(await readFile(join(pages, 'index.html'), 'utf8'), revision))
await cp(join(pages, 'assets'), join(out, 'assets'), { recursive: true })
// Keep previously shared scan links on the single dashboard.
await place(
  'scan.html',
  '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=./demo.html#findings"><a href="./demo.html#findings">Open Findings</a>',
)
await cp(join(browser, 'public'), out, { recursive: true })
await copyFile(join(browser, 'loader', 'landing.css'), join(out, 'landing.css'))
await buildArchiveScanner()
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
  ['browser-builds', 'catalog-comparison', 'source-comparison', 'mailpit', 'umami'].map(
    async (name) => {
      await copyFile(
        join(repository, 'validation', 'public', `${name}.json`),
        join(out, `${name}.json`),
      )
    },
  ),
)
await place(
  'licenses/smol-toml.txt',
  await readFile(join(browser, 'node_modules/smol-toml/LICENSE')),
)
await place(
  'licenses/NOTICE.md',
  `${notice}\n## Browser builds\n\n[Runtime, certificate and Go module notices](../pilot/licenses/NOTICE.md)\n`,
)
await Promise.all([
  ...['THIRD-PARTY.md', 'LICENSE', 'LICENSE-MIT'].map(async (name) => {
    await place(`licenses/unkernel/${name}`, await readFile(join(sdk, name)))
  }),
  ...['LICENSE', 'NOTICE.txt'].map(async (name) => {
    await place(
      `licenses/tsrs/${name}`,
      await readFile(join(browser, 'node_modules/@tsrs/wasm', name)),
    )
  }),
])
process.stdout.write(
  `browser build: ${relative(repository, out)} with bundle ${app.version.slice(0, 16)} (${String(app.tar.length)} bytes)\n`,
)
