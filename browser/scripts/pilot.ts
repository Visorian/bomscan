/** Package the Go driver and workers for the dashboard without downloading Debian. */
import { execFileSync } from 'node:child_process'
import { copyFile, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { bundlePilot } from './bundle.ts'
import { prepareCertificates } from './pilot-ca.ts'
import { prepareLibraries, runtimeNotices } from './pilot-libs.ts'
import { buildScanner, buildToolchains } from './pilot-wasm.ts'

const browser = fileURLToPath(new URL('..', import.meta.url))
const repository = join(browser, '..')
const cwd = join(repository, 'engine')
const out = join(browser, 'dist/pilot')
const sdk = join(browser, 'node_modules/unkernel')
const tsrs = join(browser, 'node_modules/@tsrs/wasm')

await rm(out, { recursive: true, force: true })
await mkdir(join(out, 'licenses/unkernel'), { recursive: true })
await mkdir(join(out, 'licenses/tsrs'))
buildToolchains(out)
buildScanner(out)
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
  const [runtime, certificates] = await Promise.all([
    runtimeNotices(licenses),
    prepareCertificates(out),
  ])
  await writeFile(
    join(licenses, 'NOTICE.md'),
    `${dashboard}\n${runtime}\n${certificates}\n## Browser Go modules\n\n${rows.join('\n')}\n`,
  )
}

await Promise.all([
  prepareLibraries(out),
  bundlePilot(out),
  copyFile(join(browser, 'node_modules/smol-toml/LICENSE'), join(out, 'licenses/smol-toml.txt')),
  ...['LICENSE', 'LICENSE-MIT', 'THIRD-PARTY.md'].map(async (file) => {
    await copyFile(join(sdk, file), join(out, 'licenses/unkernel', file))
  }),
  ...['LICENSE', 'NOTICE.txt'].map(async (file) => {
    await copyFile(join(tsrs, file), join(out, 'licenses/tsrs', file))
  }),
  notices(),
])
process.stdout.write('Packaged the browser Go driver and workers in browser/dist/pilot/\n')
