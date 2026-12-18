/** Compare the actual Wasm cataloger with a native FROM scratch build of the same files. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, copyFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { buildScanner } from './pilot-wasm.ts'

declare class Go {
  readonly importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

const repo = fileURLToPath(new URL('../..', import.meta.url))
const cli = join(repo, 'engine/bin/bomscan-engine')
const goroot = execFileSync('go', ['env', 'GOROOT'], {
  cwd: join(repo, 'engine'),
  encoding: 'utf8',
}).trim()
await import(join(goroot, 'lib/wasm/wasm_exec.js'))

async function scan(
  module: WebAssembly.Module,
  operation: string,
  artifact: string,
  buildInput: Uint8Array,
) {
  const go = new Go()
  let result = ''
  Object.assign(globalThis, {
    operation,
    artifact,
    buildInput,
    finish: (bytes: Uint8Array | null, error: string) => {
      if (error || !bytes) {
        throw new Error(error)
      }
      result = new TextDecoder().decode(bytes)
    },
  })
  await go.run(await WebAssembly.instantiate(module, go.importObject))
  return result
}

const temp = mkdtempSync('/tmp/bomscan-parity-test.')
async function check(module: WebAssembly.Module, operation: 'tar' | 'executable') {
  const context = join(temp, operation)
  const root = join(context, 'root')
  mkdirSync(root, { recursive: true })
  writeFileSync(join(context, 'Dockerfile'), 'FROM scratch\nCOPY root/ /\n')
  let input: Uint8Array
  if (operation === 'tar') {
    mkdirSync(join(root, 'assets'))
    writeFileSync(
      join(root, 'assets/main.js'),
      '// ../node_modules/.bun/demo@1.2.3/node_modules/demo/index.js\nvar bundled = true;\n',
    )
    writeFileSync(join(root, 'assets.txt'), 'a sibling after the directory\n')
    mkdirSync(join(root, 'assets-extra'))
    const manifest = JSON.stringify({ name: 'repeated', version: '4.5.6' })
    writeFileSync(join(root, 'assets/package.json'), manifest)
    writeFileSync(join(root, 'assets-extra/package.json'), manifest)
    input = execFileSync(
      'tar',
      [
        '-cf',
        '-',
        '--owner=123',
        '--group=456',
        './assets-extra/package.json',
        './assets.txt',
        './assets/main.js',
        './assets/package.json',
      ],
      { cwd: root },
    )
  } else {
    copyFileSync(cli, join(root, 'tool'))
    input = readFileSync(cli)
  }
  const out = join(temp, `${operation}-out`)
  execFileSync(cli, ['build', '--cache', join(temp, 'cache'), '--output', out, context])
  const expected = readFileSync(join(out, 'sbom.cdx.json'), 'utf8')
  const actual = await scan(module, operation, operation === 'tar' ? 'dist.tar' : 'tool', input)
  assert.ok(expected.includes(operation === 'tar' ? 'pkg:npm/demo@1.2.3' : 'pkg:golang/'))
  if (operation === 'tar') {
    assert.ok(expected.includes('pkg:npm/repeated@4.5.6'))
  }
  assert.equal(actual, expected)
  process.stdout.write(`Matched the native CycloneDX document for ${operation}.\n`)
}

try {
  buildScanner(temp)
  const module = await WebAssembly.compile(readFileSync(join(temp, 'pilot.wasm')))
  await check(module, 'tar')
  await check(module, 'executable')
} finally {
  execFileSync('chmod', ['-R', 'u+rwX', temp])
  rmSync(temp, { recursive: true, force: true })
}
