/** Compare the Wasm cataloger with native directory scans of local test files. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { engineVersion } from '../../tools/engine-version.ts'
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
  let failure = ''
  Object.assign(globalThis, {
    operation,
    artifact,
    buildInput,
    finish: (bytes: Uint8Array | null, error: string) => {
      failure = error
      if (bytes) {
        result = new TextDecoder().decode(bytes)
      }
    },
  })
  await go.run(await WebAssembly.instantiate(module, go.importObject))
  if (failure || !result) {
    throw new Error(failure || 'Missing pilot SBOM')
  }
  return result
}

// The installed database is encountered second in the tar, but first in the
// native directory walk. Only the hardlink's name identifies it as an APK DB.
function runtime(root: string) {
  for (const dir of ['bin', 'etc', 'lib/apk/db', 'usr/lib', 'tmp']) {
    mkdirSync(join(root, dir), { recursive: true })
  }
  chmodSync(join(root, 'tmp'), 0o1777)
  writeFileSync(join(root, 'usr/lib/os-release'), 'ID=alpine\nVERSION_ID=3.25.1\n')
  symlinkSync('../usr/lib/os-release', join(root, 'etc/os-release'))
  writeFileSync(join(root, 'bin/busybox'), 'busybox')
  chmodSync(join(root, 'bin/busybox'), 0o4755)
  symlinkSync('/bin/busybox', join(root, 'bin/sh'))
  writeFileSync(
    join(root, 'usr/lib/packages'),
    'P:busybox\nV:1.38.0-r9\nA:x86_64\nF:bin\nR:busybox\n\n',
  )
  linkSync(join(root, 'usr/lib/packages'), join(root, 'lib/apk/db/installed'))
  return execFileSync(
    'tar',
    ['-cf', '-', '--owner=0', '--group=0', './usr', './lib', './bin', './etc', './tmp'],
    {
      cwd: root,
    },
  )
}

const missingCapability = /missing capability target/u
const throughSymlink = /build output "bin\/sh" is not a directory/u
const temp = mkdtempSync('/tmp/bomscan-parity-test.')
const native = join(temp, 'native')
async function check(module: WebAssembly.Module, fixture: 'tar' | 'executable' | 'runtime') {
  const operation = fixture === 'executable' ? 'executable' : 'tar'
  const root = join(temp, fixture)
  mkdirSync(root)
  let input: Uint8Array
  if (fixture === 'runtime') {
    input = runtime(root)
  } else if (fixture === 'tar') {
    mkdirSync(join(root, 'assets'))
    writeFileSync(
      join(root, 'assets/main.js'),
      '// ../node_modules/.bun/demo@1.2.3/node_modules/demo/index.js\nvar bundled = true;\n',
    )
    writeFileSync(join(root, 'assets/vendor.js'), 'const vendored = true;\n')
    writeFileSync(
      join(root, 'assets/vendor.js.map'),
      JSON.stringify({
        version: 3,
        sources: ['../node_modules/.pnpm/something@1.2.3/node_modules/something/index.js'],
        mappings: 'AAAA',
      }),
    )
    // A license report can list packages that never reached the bundle.
    mkdirSync(join(root, '.vite'))
    writeFileSync(
      join(root, '.vite/license.json'),
      JSON.stringify([
        { name: 'something', version: '1.2.3', identifier: 'MIT' },
        { name: 'unshipped', version: '7.8.9', identifier: 'MIT' },
      ]),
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
        './assets/vendor.js',
        './assets/vendor.js.map',
        './.vite/license.json',
      ],
      { cwd: root },
    )
  } else {
    copyFileSync(cli, join(root, 'tool'))
    input = readFileSync(cli)
  }
  // The host uid and gid in the fixture map to root in an isolated user namespace.
  const expected = execFileSync('unshare', ['--map-root-user', native, root, engineVersion(repo)], {
    encoding: 'utf8',
  })
  const actual = await scan(module, operation, operation === 'tar' ? 'dist.tar' : 'tool', input)
  if (fixture === 'runtime') {
    assert.ok(expected.includes('pkg:apk/alpine/busybox@1.38.0-r9'))
    // Runtime owners belong to the base. Ordinary build outputs use root ownership.
    const owned = execFileSync('tar', [
      '-cf',
      '-',
      '--owner=65532',
      '--group=65532',
      '-C',
      root,
      '.',
    ])
    const normalized = await scan(module, 'tar', 'outputs.tar', owned)
    assert.equal(normalized, expected)
    const retained = await scan(module, 'runtime', '{}', owned)
    assert.notEqual(retained, normalized)
    assert.equal(await scan(module, 'runtime', '{}', input), expected)
    const plan = JSON.stringify({ binary: '/bin/busybox', capability: 'cap_net_raw=ep' })
    assert.notEqual(await scan(module, 'runtime', plan, input), expected)
    await assert.rejects(
      scan(module, 'runtime', plan.replace('busybox', 'sh'), input),
      missingCapability,
    )
    // Rename only the archive entry. The fixture never writes through the link.
    const unsafe = execFileSync(
      'tar',
      [
        '-cf',
        '-',
        '--transform=s|usr/lib/packages|bin/sh/packages|',
        './bin/sh',
        './usr/lib/packages',
      ],
      { cwd: root },
    )
    await assert.rejects(scan(module, 'tar', 'unsafe.tar', unsafe), throughSymlink)
  } else if (fixture === 'tar') {
    assert.ok(expected.includes('pkg:npm/demo@1.2.3'))
    assert.ok(expected.includes('pkg:npm/repeated@4.5.6'))
    assert.ok(expected.includes('pkg:npm/something@1.2.3'), 'Missing pnpm source map package')
    assert.ok(!expected.includes('pkg:npm/unshipped'), 'License report counted as shipped code')
  } else {
    assert.ok(expected.includes('pkg:golang/'))
  }
  assert.equal(actual, expected)
  process.stdout.write(`Matched the native CycloneDX document for ${fixture}.\n`)
}

try {
  const cwd = join(repo, 'engine')
  execFileSync('go', ['build', '-o', native, './cmd/bomscan-pilot/testdata/native'], { cwd })
  execFileSync(
    'go',
    ['test', '-exec', join(goroot, 'lib/wasm/go_js_wasm_exec'), './cmd/bomscan-pilot'],
    { cwd, env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' } },
  )
  buildScanner(temp)
  const module = await WebAssembly.compile(readFileSync(join(temp, 'pilot.wasm')))
  await check(module, 'tar')
  await check(module, 'executable')
  await check(module, 'runtime')
} finally {
  execFileSync('chmod', ['-R', 'u+rwX', temp])
  rmSync(temp, { recursive: true, force: true })
}
