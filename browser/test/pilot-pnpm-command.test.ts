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

function project(
  run: (
    pnpm: (...args: string[]) => { status: number | null; lines: string[] },
    root: string,
  ) => void,
) {
  const root = mkdtempSync('/tmp/bomscan-pnpm-command.')
  try {
    mkdirSync(join(root, 'node_modules/.bin'), { recursive: true })
    const tool = '#!/bin/sh\necho "tool $*"\n'
    writeFileSync(join(root, 'node_modules/.bin/tool'), tool, { mode: 0o755 })
    writeFileSync(join(root, 'pnpm.mjs'), pnpmCommand)
    const pnpm = `#!/bin/sh\nexec "${process.execPath}" "${root}/pnpm.mjs" "$@"\n`
    writeFileSync(join(root, 'node_modules/.bin/pnpm'), pnpm, { mode: 0o755 })
    writeFileSync(join(root, 'package.json'), JSON.stringify(manifest))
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
