import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { pnpmCommand } from '../pilot/pnpm-command.ts'

const manifest = {
  name: 'demo',
  version: '1.2.3',
  config: { mode: 'fast' },
  engines: { node: '>=20' },
  scripts: {
    prebuild: 'echo before',
    build: 'tool $npm_package_name@$npm_package_version $npm_lifecycle_event',
    postbuild: 'echo after',
    'js:a': 'echo a',
    'js:b': 'echo b',
    fail: 'exit 3',
    publish: 'echo wrong',
    prelint: 'echo early',
    lint: 'pnpm run prelint && echo lint',
    show: 'echo $npm_package_config_mode $npm_package_engines_node $(basename $npm_package_json)',
  },
}

type Scripts = Record<string, string>

function project(
  run: (
    pnpm: (...args: string[]) => { status: number | null; lines: string[] },
    root: string,
  ) => void,
  scripts: Scripts = manifest.scripts,
) {
  const root = mkdtempSync('/tmp/bomscan-pnpm-command.')
  try {
    mkdirSync(join(root, 'node_modules/.bin'), { recursive: true })
    const tool = '#!/bin/sh\necho "tool $*"\n'
    writeFileSync(join(root, 'node_modules/.bin/tool'), tool, { mode: 0o755 })
    const show = `#!/bin/sh\nprintf '[%s]' "$MODE" "$@"\necho\nexit "\${CODE:-0}"\n`
    writeFileSync(join(root, 'node_modules/.bin/show'), show, { mode: 0o755 })
    writeFileSync(join(root, 'pnpm.mjs'), pnpmCommand)
    const pnpm = `#!/bin/sh\nexec "${process.execPath}" "${root}/pnpm.mjs" "$@"\n`
    writeFileSync(join(root, 'node_modules/.bin/pnpm'), pnpm, { mode: 0o755 })
    writeFileSync(join(root, 'package.json'), JSON.stringify({ ...manifest, scripts }))
    run((...args) => {
      const result = spawnSync(process.execPath, [join(root, 'pnpm.mjs'), ...args], {
        cwd: root,
        encoding: 'utf8',
      })
      const lines = result.stdout
        .split('\n')
        .filter((line) => line !== '' && !line.startsWith('$ '))
      return { status: result.status, lines }
    }, root)
  } finally {
    rmSync(root, { recursive: true })
  }
}

test('runs package scripts and binaries like pnpm', () => {
  project((pnpm) => {
    const build = ['before', "tool demo@1.2.3 build it's --watch", 'after']
    assert.deepEqual(pnpm('run', 'build', "it's", '--watch'), { status: 0, lines: build })
    assert.deepEqual(pnpm('build').lines, ['before', 'tool demo@1.2.3 build', 'after'])
    assert.deepEqual(pnpm('run', '/^js:/').lines, ['a', 'b'])
    assert.deepEqual(pnpm('exec', 'tool', 'x').lines, ['tool x'])
    assert.deepEqual(pnpm('lint').lines, ['early', 'lint'])
    assert.deepEqual(pnpm('show').lines, ['fast >=20 package.json'])
    assert.equal(pnpm('run', 'fail').status, 3)
  })
})

test('leaves other commands to pnpm', () => {
  project((pnpm, root) => {
    // Only the guest provides the command that loads pnpm.
    for (const args of [['publish'], ['-r', 'build'], ['run', 'missing'], ['exec', '-r', 'tool']]) {
      assert.deepEqual(pnpm(...args), { status: 1, lines: [] })
    }
    writeFileSync(join(root, '.npmrc'), 'enable-pre-post-scripts=false\n')
    assert.deepEqual(pnpm('build'), { status: 1, lines: [] })
  })
})

function emulated(
  scripts: Scripts,
  run: Parameters<typeof project>[0],
  config = 'shellEmulator: true\n',
) {
  project((pnpm, root) => {
    writeFileSync(join(root, 'pnpm-workspace.yaml'), config)
    run(pnpm, root)
  }, scripts)
}

test('runs simple scripts for the shell emulator without loading pnpm', () => {
  const scripts = {
    prebuild: 'tool before',
    build: 'pnpm generate && show done',
    generate: 'show --stub&&show ./scripts/generate.ts',
    quotes: `show 'a  $HOME *' "it's; b|c" d'e'"f" '' --x=1`,
    variables: `MODE=fast show && MODE='a b' CODE=0 show x && show`,
    literal: `'MODE=fast' show`,
    fail: 'show one && CODE=7 show two && show three',
    nested: 'pnpm run fail && show four',
    missing: 'no-such-tool && show five',
  }
  emulated(scripts, (pnpm) => {
    const build = ['tool before', '[][--stub]', '[][./scripts/generate.ts]', '[][done][--a=b][c d]']
    assert.deepEqual(pnpm('run', 'build', '--a=b', 'c d'), { status: 0, lines: build })
    assert.deepEqual(pnpm('quotes').lines, ["[][a  $HOME *][it's; b|c][def][][--x=1]"])
    assert.deepEqual(pnpm('variables').lines, ['[fast]', '[a b][x]', '[]'])
    assert.equal(pnpm('literal').status, 127)
    assert.deepEqual(pnpm('fail'), { status: 7, lines: ['[][one]', '[][two]'] })
    assert.deepEqual(pnpm('nested'), { status: 7, lines: ['[][one]', '[][two]'] })
    assert.deepEqual(pnpm('missing'), { status: 127, lines: [] })
    assert.deepEqual(pnpm('exec', 'tool', '*').lines, ['tool *'])
  })
})

const unsupported = [
  'show a; show b',
  'show a || show b',
  'show a | show',
  'show a & show b',
  'show a > out',
  'show $HOME',
  'show "$HOME"',
  'show $(show)',
  'show `show`',
  'show "`show`"',
  String.raw`show a\ b`,
  String.raw`show "a\"b"`,
  'show *.json',
  'show src/{a,b}',
  'show ~',
  'show a # b',
  '(show a)',
  '! show a',
  'show a\nshow b',
  "show 'a",
  'show a &&',
  '&& show a',
  'show a && && show b',
  'MODE=fast',
  'MODE=fast && show a',
  'cd src && show a',
  'export MODE=fast && show a',
  'echo -n a',
  "'exit' 3",
]
test.each(unsupported.map((build): [string] => [build]))(
  'leaves %p to the shell emulator of pnpm',
  (build) => {
    emulated({ prebuild: 'show before', build }, (pnpm) => {
      // Nothing may run before pnpm takes over, since pnpm starts with the first script.
      assert.deepEqual(pnpm('build'), { status: 1, lines: [] })
    })
  },
)

test('leaves unusual arguments and other script settings to pnpm with the shell emulator', () => {
  const scripts = { build: 'show a' }
  emulated(scripts, (pnpm) => {
    assert.deepEqual(pnpm('build', '*.js'), { status: 1, lines: [] })
    assert.deepEqual(pnpm('build', "it's"), { status: 1, lines: [] })
  })
  for (const setting of ['scriptShell: bash', 'enablePrePostScripts: false', 'nodeOptions: --x']) {
    emulated(
      scripts,
      (pnpm) => {
        assert.deepEqual(pnpm('build'), { status: 1, lines: [] })
      },
      `shellEmulator: true\n${setting}\n`,
    )
  }
})
