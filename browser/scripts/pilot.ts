/** Build the standalone experiment without downloading a guest OS or publishing it with the dashboard. */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { fields, parse } from '../../shared/json.ts'
import { engineVersion } from '../../tools/engine-version.ts'
import { prepareDriver } from './go-driver.ts'
import { prepareLibraries, runtimeNotices } from './pilot-libs.ts'

const browser = fileURLToPath(new URL('..', import.meta.url))
const repository = join(browser, '..')
const cwd = join(repository, 'engine')
const out = join(browser, 'dist/pilot')
const sdk = join(browser, 'node_modules/unkernel')

async function bundle(name: string): Promise<void> {
  const built = await Bun.build({
    entrypoints: [join(browser, 'pilot', `${name}.ts`)],
    outdir: out,
    target: 'browser',
    naming: `${name}.js`,
    format: name === 'go-worker' ? 'iife' : 'esm',
    minify: true,
  })
  if (!built.success) {
    throw new Error(built.logs.map((entry) => entry.message).join('\n'))
  }
}

function wasm(name: string, pkg: string, flags = ''): void {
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

const kernel = await readFile(join(sdk, 'dist/unkernel.wasm'))
const pins = fields(parse(await readFile(join(repository, 'engine-vm/pins.json'), 'utf8')))
if (createHash('sha256').update(kernel).digest('hex') !== pins.get('kernelSha256')) {
  throw new Error('Pilot kernel does not match the pinned unkernel release.')
}
await rm(out, { recursive: true, force: true })
await mkdir(join(out, 'licenses/unkernel'), { recursive: true })
const root = execFileSync('go', ['env', 'GOROOT'], { cwd, encoding: 'utf8' }).trim()
for (const tool of ['asm', 'compile', 'pack', 'link']) {
  wasm(tool, `cmd/${tool}`)
}
wasm('pilot', './cmd/bomscan-pilot', `-X main.version=${engineVersion(repository)}`)
// The shared notices cover both browser catalogers and the pilot’s Dockerfile parser.
async function notices(): Promise<void> {
  const format = '{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}{{end}}{{end}}'
  const modules = execFileSync(
    'go',
    ['list', '-deps', '-f', format, './cmd/bomscan-pilot', './cmd/bomscan-browser'],
    {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' },
    },
  )
  const licenses = join(out, 'licenses')
  const rows = await Promise.all(
    [...new Set(modules.trim().split('\n'))].toSorted().map(async (row) => {
      const [name, dir] = row.split('\t')
      if (name === undefined || dir === undefined) {
        throw new Error('Could not locate Go module notices.')
      }
      const filename = `${basename(name)}.txt`
      const text = await readFile(join(dir, 'LICENSE'), 'utf8')
      const extra = (await readdir(dir)).includes('NOTICE')
        ? await readFile(join(dir, 'NOTICE'), 'utf8')
        : ''
      await writeFile(join(licenses, filename), `${text}\n${extra}`)
      return `- [${name}](${filename})`
    }),
  )
  const dashboard = await readFile(join(browser, 'NOTICE.md'), 'utf8')
  const runtime = await runtimeNotices(licenses)
  await writeFile(
    join(licenses, 'NOTICE.md'),
    `${dashboard}\n${runtime}\n## Browser Go modules\n\n${rows.join('\n')}\n`,
  )
}

await Promise.all([
  prepareDriver(out, root),
  prepareLibraries(out),
  ...['main', 'run', 'go-worker'].map(async (name) => {
    await bundle(name)
  }),
  ...['index.html', 'pilot.css'].map(async (file) => {
    await copyFile(join(browser, 'pilot', file), join(out, file))
  }),
  ...['LICENSE', 'LICENSE-MIT', 'THIRD-PARTY.md'].map(async (file) => {
    await copyFile(join(sdk, file), join(out, 'licenses/unkernel', file))
  }),
  ...['atkinson-hyperlegible-next', 'atkinson-hyperlegible-mono'].map(async (name) => {
    const font = join(repository, 'src/assets/fonts', name)
    await copyFile(`${font}.woff2`, join(out, `${name}.woff2`))
    await copyFile(`${font}-OFL.txt`, join(out, 'licenses', `${name}-OFL.txt`))
  }),
  notices(),
  copyFile(join(browser, 'public/favicon.svg'), join(out, 'favicon.svg')),
  copyFile(join(root, 'lib/wasm/wasm_exec.js'), join(out, 'wasm_exec.js')),
  writeFile(join(out, 'unkernel.wasm'), kernel),
])
process.stdout.write('Built the browser compiler pilot in browser/dist/pilot/index.html\n')
