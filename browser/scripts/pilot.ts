/** Build the standalone experiment without downloading a guest OS or publishing it with the dashboard. */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { fields, parse } from '../../shared/json.ts'
import { engineVersion } from '../../tools/engine-version.ts'
import { generatePlans } from './go-plan.ts'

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
const modules = ['github.com/google/go-containerregistry', 'github.com/klauspost/compress']
await Promise.all([
  generatePlans(out, root),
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
  ...modules.map(async (module) => {
    const dir = execFileSync('go', ['list', '-m', '-f', '{{.Dir}}', module], {
      cwd,
      encoding: 'utf8',
    }).trim()
    if (!dir) {
      throw new Error(`Could not locate the license for ${module}`)
    }
    await copyFile(join(dir, 'LICENSE'), join(out, 'licenses', `${basename(module)}.txt`))
  }),
  copyFile(join(browser, 'NOTICE.md'), join(out, 'licenses/NOTICE.md')),
  copyFile(join(browser, 'public/favicon.svg'), join(out, 'favicon.svg')),
  copyFile(join(root, 'lib/wasm/wasm_exec.js'), join(out, 'wasm_exec.js')),
  writeFile(join(out, 'unkernel.wasm'), kernel),
])
process.stdout.write('Built the browser compiler pilot in browser/dist/pilot/index.html\n')
