import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

import { createKernel, MemoryFs } from 'unkernel/node'

import { Transaction } from '../pilot/transaction.ts'
import { tscCommand, tsrs } from '../pilot/tsc.ts'

const project = '/tmp/project'
const packages = '/tmp/node_modules'
const compiled = /tsrs 7\.1\.2 compiled \/tmp\/project in place of TypeScript 6\.0\.3/u
const copied = /export const b = a/u
const declared = /index\.d\.ts\nindex\.js\n/u
const changed = /a = 20/u
const own = /^typescript@6\.0\.3/u
const untouched = /@[56]\.\d\.\d -p \./u
const plugin = /base\.json configures a transform plugin/u
const outside = /is outside the project and its packages/u
const environment = /^MODE=strict$/mu
const denied = /Permission denied/u
const cycle = /symbolic links/u
const version = /wasm-(.+)\.tgz$/u

async function module() {
  return await WebAssembly.compile(
    await readFile(new URL(import.meta.resolve('@tsrs/wasm/tsrs.wasm'))),
  )
}

/** The guest's BusyBox runs this script in place of a real compiler, which needs a download. */
function compiler(name: string) {
  return `#!/bin/sh
echo "${name} $*|$PWD|$MODE"
ls dist 2>/dev/null
[ "$1" != --init ] || env
exit "\${CODE:-0}"
`
}

interface Options {
  files: Record<string, string>
  /** Installed packages by their directory in node_modules, as name@version. */
  installed?: Record<string, string>
  load?: () => Promise<WebAssembly.Module>
}

async function guest(
  { files, installed = { typescript: 'typescript@6.0.3' }, load = module }: Options,
  run: (tools: {
    sh: (script: string) => Promise<{ code: number | null; out: string }>
    source: MemoryFs
    modules: MemoryFs
    log: string[]
    compilers: ReadonlySet<string>
  }) => Promise<void>,
) {
  const source = new MemoryFs()
  const modules = new MemoryFs()
  source.writeLink('node_modules', packages)
  for (const [path, text] of Object.entries(files)) {
    source.writeFile(path, text)
  }
  const links: string[] = []
  for (const [path, id] of Object.entries(installed)) {
    const at = id.lastIndexOf('@')
    const manifest = { name: id.slice(0, at), version: id.slice(at + 1) }
    modules.writeFile(`${path}/package.json`, JSON.stringify(manifest))
    modules.writeFile(`${path}/bin/tsc`, compiler(id), { mode: 0o755 })
    const nested = path.lastIndexOf('node_modules/')
    const root = nested === -1 ? '' : path.slice(0, nested + 'node_modules/'.length)
    modules.writeLink(`${root}.bin/tsc`, `../${path.slice(root.length)}/bin/tsc`)
    links.push(`${root}.bin/tsc`)
  }
  const log: string[] = []
  const mounts = new Map([
    [project, source],
    [packages, modules],
  ])
  const tsc = tscCommand(
    mounts,
    (message) => {
      log.push(message)
    },
    load,
  )
  tsc.replace(packages, links)
  const vm = await createKernel({
    commands: tsc.commands,
    memoryMiB: 256,
    mounts: Object.fromEntries(mounts),
  })
  try {
    await run({
      sh: async (script) => {
        const { exitCode, stdout } = await vm.exec('sh', ['-c', `exec 2>&1; ${script}`], {
          cwd: project,
          env: { MODE: 'strict', PATH: `${packages}/.bin:/bin:/usr/bin` },
        })
        return { code: exitCode, out: stdout }
      },
      source,
      modules,
      log,
      compilers: tsc.compilers,
    })
  } finally {
    await vm.stop()
  }
}

const config = JSON.stringify({
  compilerOptions: { outDir: 'dist', rootDir: 'src', module: 'esnext', target: 'es2022' },
  include: ['src'],
})

test('a script reads the new files right after tsc', async () => {
  const files = { 'tsconfig.json': config, 'src/a.ts': 'export const a: number = 2\n' }
  await guest({ files }, async ({ sh, source, compilers, log }) => {
    const old = 'export const a = 1;\n'
    source.writeFile('dist/a.js', old)
    // Every lookup before tsc fills the guest's cache. The rewritten file keeps its size.
    const { code, out } = await sh(
      'ls dist; cat dist/a.js dist/b.js dist/new/c.js 2>/dev/null; ' +
        "mkdir -p src/new; echo 'export {}' > src/new/c.ts; " +
        'tsc && cp dist/a.js dist/b.js && cat dist/b.js dist/new/c.js && ls dist',
    )
    const text = 'export const a = 2;\n'
    assert.equal(text.length, old.length)
    assert.deepEqual(
      { code, out },
      { code: 0, out: `a.js\n${old}${text}export {};\na.js\nb.js\nnew\n` },
    )
    assert.equal(source.readText('dist/b.js'), text)
    assert.deepEqual([...compilers], ['tsrs 7.1.2 in place of TypeScript 6.0.3'])
    assert.match(log.join('\n'), compiled)
  })
}, 30_000)

function snapshot(fs: MemoryFs, dir = ''): string[] {
  const entries: string[] = []
  for (const { name, type } of fs.readdir(dir)) {
    const path = `${dir}/${name}`
    const { mode, mtimeMs, ino } = fs.getattr(path)
    const text = type === 'file' ? fs.readText(path) : ''
    entries.push([path, type, mode, mtimeMs, ino, text].join(' '))
    if (type === 'dir') {
      entries.push(...snapshot(fs, path))
    }
  }
  return entries
}

const reference = (path: string, references: { path: string }[] = []) => ({
  [`${path}/tsconfig.json`]: JSON.stringify({
    compilerOptions: { composite: true, outDir: 'dist', rootDir: 'src' },
    include: ['src'],
    references,
  }),
})
const workspace = {
  'tsconfig.json': '{"files":[],"references":[{"path":"./b"}]}',
  ...reference('a'),
  ...reference('b', [{ path: '../a' }]),
  'a/src/index.ts': 'export const a = 1\n',
  'b/src/index.ts': "import { a } from '../../a/src/index.js'\nexport const b: number = a\n",
}

test('a build with references reads what it wrote before', async () => {
  await guest({ files: workspace }, async ({ sh, source, log }) => {
    const first = await sh('tsc -b && cat b/dist/index.js && ls a/dist')
    assert.equal(first.code, 0, log.join('\n'))
    assert.match(first.out, copied)
    assert.match(first.out, declared)
    const built = snapshot(source)
    // Nothing changed, so the times and build info must tell the second run to do nothing.
    assert.deepEqual(await sh('tsc -b'), { code: 0, out: '' })
    assert.deepEqual(snapshot(source), built)
    await sh("echo 'export const a = 20' > a/src/index.ts; rm b/dist/index.js; tsc -b")
    assert.match(source.readText('a/dist/index.js'), changed)
    assert.ok(source.exists('b/dist/index.js'))
  })
}, 30_000)

const nested = `export const a = ${'('.repeat(200_000)}1${')'.repeat(200_000)}\n`
const failures: Record<
  string,
  { files: Record<string, string>; args?: string; load?: Options['load']; reason: RegExp }
> = {
  'a type error after another project emitted': {
    files: { ...workspace, 'b/src/index.ts': 'export const b: string = 1\n' },
    args: '-b',
    reason: /tsrs exited with \d.*TS2322/u,
  },
  'an option that TypeScript 7 rejects': {
    files: { 'tsconfig.json': config, 'src/a.ts': 'export {}\n' },
    args: '--target es5',
    reason: /tsrs exited with \d.*TS5108/u,
  },
  'a trap': {
    files: { 'tsconfig.json': config, 'src/a.ts': nested },
    reason: /tsrs exited with 5/u,
  },
  'a load failure': {
    files: { 'tsconfig.json': config, 'src/a.ts': 'export {}\n' },
    load: async () => await Promise.reject(new Error('Integrity check failed.')),
    reason: /Integrity check failed/u,
  },
}
for (const [name, { files, args = '', load = module, reason }] of Object.entries(failures)) {
  test(`only the project's compiler answers after ${name}`, async () => {
    const before = { ...files, 'dist/old.js': 'old', 'a/tsconfig.tsbuildinfo': '{}' }
    await guest({ files: before, load }, async ({ sh, source, modules, log, compilers }) => {
      const original = [snapshot(source), snapshot(modules)]
      const { code, out } = await sh(`CODE=7 tsc ${args} 'two words'`)
      const call = `typescript@6.0.3 ${args ? `${args} ` : ''}two words|${project}|strict`
      assert.deepEqual({ code, out }, { code: 7, out: `${call}\nold.js\n` })
      assert.deepEqual([snapshot(source), snapshot(modules)], original)
      // The stray argument alone would fail too.
      await sh(`tsc ${args}`)
      assert.match(log.at(-1) ?? '', reason)
      assert.deepEqual([snapshot(source), snapshot(modules)], original)
      assert.deepEqual([...compilers], ["the project's TypeScript 6.0.3"])
    })
  }, 60_000)
}

test('each directory keeps its own compiler', async () => {
  const installed = {
    typescript: 'typescript@7.1.2',
    'old/node_modules/typescript': 'typescript@5.9.3',
    'new/node_modules/typescript': 'typescript@6.0.3',
    'other/node_modules/tsc': 'tsc@6.0.0',
    'fork/node_modules/typescript': '@fork/typescript@6.0.3',
  }
  const files = { 'tsconfig.json': config, 'src/a.ts': 'const a: string = 1\n' }
  await guest({ files, installed }, async ({ sh, modules, log }) => {
    for (const name of ['old', 'other', 'fork']) {
      const link = `${name}/node_modules/.bin/tsc`
      assert.equal(modules.getattr(link).type, 'symlink')
      // oxlint-disable-next-line no-await-in-loop -- the log must stay empty after each call.
      assert.match((await sh(`${packages}/${link} -p .`)).out, untouched)
      assert.deepEqual(log, [])
    }
    for (const [link, id] of [
      ['.bin/tsc', 'typescript@7.1.2'],
      ['new/node_modules/.bin/tsc', 'typescript@6.0.3'],
    ] as const) {
      // oxlint-disable-next-line no-await-in-loop -- each call adds the last log line.
      const { out } = await sh(`PATH=${packages}/${link.slice(0, -4)}:$PATH tsc`)
      assert.equal(out, `${id} |${project}|strict\n`)
      assert.match(log.at(-1) ?? '', new RegExp(`project's TypeScript ${id.slice(11)}`, 'u'))
    }
  })
}, 30_000)

test('modes and plugins that tsrs lacks go to the project without running it', async () => {
  const extended = '{ "extends": "./base", /* typia */ "include": ["src"] }'
  const files = {
    'src/a.ts': 'export {}\n',
    'tsconfig.json': extended,
    'base.json': `{"compilerOptions":{"noEmit":true,"plugins":[{"transform":"x"}],}}`,
    'service.json':
      '{"compilerOptions":{"noEmit":true,"plugins":[{"name":"next"}]},"include":["src"]}',
  }
  let loads = 0
  const load = async () => {
    loads++
    return await module()
  }
  await guest({ files, load }, async ({ sh, log }) => {
    for (const mode of ['--watch', '-w', '--lsp', '--api', '--generateTrace x', '-v']) {
      // oxlint-disable-next-line no-await-in-loop -- one guest runs one call after another.
      assert.equal((await sh(`tsc ${mode}`)).out, `typescript@6.0.3 ${mode}|${project}|strict\n`)
    }
    const direct = await sh(`${packages}/typescript/bin/tsc --init`)
    assert.match(direct.out, environment)
    assert.deepEqual(await sh('tsc --init'), direct)
    assert.equal(loads, 0)
    assert.match((await sh('tsc')).out, own)
    assert.match(log.at(-1) ?? '', plugin)
    // Editor plugins such as the one of Next.js do not change the output.
    assert.deepEqual(await sh('tsc -p service.json'), { code: 0, out: '' })
    assert.equal(loads, 1)
  })
}, 30_000)

test('tsrs never follows a path out of the mounts', async () => {
  const files = { 'tsconfig.json': config, 'src/a.ts': 'export const a = 1\n' }
  await guest({ files }, async ({ sh, source, log }) => {
    await sh('mkdir /tmp/out; echo "export const secret = 1" > /tmp/out/b.ts; ln -s /tmp/out link')
    await sh('ln -s ../../out/b.ts src/linked.ts')
    const paths = ['../out/b.ts', '/tmp/out/b.ts', 'link/b.ts', 'src/linked.ts']
    for (const args of [
      ...paths.map((path) => `--ignoreConfig --noEmit ${path}`),
      '--outDir ../out',
      '--outDir /tmp/out',
      '--outDir link',
    ]) {
      // oxlint-disable-next-line no-await-in-loop -- each call adds the last log line.
      const { out } = await sh(`tsc ${args}`)
      assert.match(out, own, args)
      assert.match(log.at(-1) ?? '', outside, args)
    }
    assert.equal((await sh('ls /tmp/out')).out, 'b.ts\n')
    source.rm('src/linked.ts')
    assert.equal((await sh('tsc --noEmit')).code, 0)
  })
}, 30_000)

test('a transaction resolves links and applies all changes at once', () => {
  const source = new MemoryFs({ 'a.txt': 'old', dir: { 'x.txt': 'x', sub: { 'y.txt': 'y' } } })
  const modules = new MemoryFs({ pkg: { 'index.js': '1' } })
  source.writeLink('node_modules', packages)
  source.writeLink('alias', 'dir')
  source.writeLink('loop', 'loop')
  source.writeLink('up', '../../etc')
  const original = [snapshot(source), snapshot(modules)]
  const files = new Transaction(
    new Map([
      [project, source],
      [packages, modules],
    ]),
  )
  const text = (path: string) => new TextDecoder().decode(files.readFile(`${project}/${path}`))
  const write = (path: string, value: string, append = false) => {
    files.writeFile(`${project}/${path}`, new TextEncoder().encode(value), append)
  }
  assert.equal(files.realpath(`${project}/node_modules/pkg/index.js`), `${packages}/pkg/index.js`)
  write('alias/new/z.txt', 'z')
  write('alias/new/z.txt', 'z', true)
  assert.equal(text('dir/new/z.txt'), 'zz')
  assert.deepEqual(files.readDir(`${project}/dir`), [
    ['f', 'x.txt'],
    ['d', 'sub'],
    ['d', 'new'],
  ])
  files.chtimes(`${project}/a.txt`, 0n, 5_000_000n)
  assert.equal(files.stat(`${project}/a.txt`).mtimeNs, 5_000_000n)
  assert.equal(text('a.txt'), 'old')
  files.remove(`${project}/dir`)
  assert.throws(() => text('dir/sub/y.txt'))
  assert.throws(() => text('alias/x.txt'))
  write('dir/only.txt', 'new')
  assert.deepEqual(files.readDir(`${project}/alias`), [['f', 'only.txt']])
  write('node_modules/.cache/info', 'i')
  files.remove(`${project}/alias`)
  assert.throws(() => text('loop'), cycle)
  assert.equal(files.problem, undefined)
  for (const path of ['up/passwd', '../secret', '../../etc/passwd']) {
    assert.throws(() => text(path), denied)
    assert.throws(() => {
      write(path, 'x')
    }, denied)
  }
  for (const path of ['../package.json', '../../node_modules/x']) {
    assert.throws(() => {
      write(path, 'x')
    }, denied)
  }
  assert.match(String(files.problem), outside)
  assert.deepEqual([snapshot(source), snapshot(modules)], original)

  files.commit()
  assert.deepEqual(source.list('dir'), ['only.txt'])
  assert.equal(source.readText('dir/only.txt'), 'new')
  assert.equal(source.exists('alias'), false)
  assert.equal(source.getattr('a.txt').mtimeMs, 5)
  assert.equal(modules.readText('.cache/info'), 'i')
})

test('the archive is the locked package', async () => {
  const lock = await readFile(new URL('../bun.lock', import.meta.url), 'utf8')
  assert.ok(lock.includes(`"sha512-${tsrs.sha512}"`))
  assert.ok(lock.includes(`"@tsrs/wasm@${version.exec(tsrs.url)?.[1] ?? ''}"`))
})
