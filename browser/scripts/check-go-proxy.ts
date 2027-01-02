// Exercise the packaged worker with one command and a local module. WebKit
// preflights an explicit User-Agent, which the Go proxy does not allow.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { BuildMessage, BuildResult } from '../pilot/messages.ts'
import { checkGoList } from './check-go-list.ts'
import { buildScanner, buildToolchains } from './pilot-wasm.ts'

// Worker-only PRs reuse the script bundle and need no guest image or runtime downloads.
const fromBundle = process.argv.includes('--from-bundle')
const worker = new URL(
  fromBundle ? '../.cache/scripts/pilot/run.js' : '../dist/pilot/run.js',
  import.meta.url,
)
const pilot = fileURLToPath(new URL('.', worker))
if (fromBundle) {
  buildToolchains(pilot)
  buildScanner(pilot)
}
const sha = 'a'.repeat(40)
const app = new Map([
  ['go.mod', 'module example.org/app\n\ngo 1.26\n\nrequire example.org/demo v1.0.0\n'],
  [
    'go.sum',
    `example.org/demo v1.0.0 h1:zVGzc5ybZHWH4NHBHAOUyStch0KrjKWOwDS5vS3lUzw=
example.org/demo v1.0.0/go.mod h1:WEmBxSat7swVo/evmgSH0U3rJT5tD3GSWMknNGfcpJc=
`,
  ],
  ['cmd/tool/main.go', 'package main\nimport _ "example.org/demo"\nfunc main() {}\n'],
])
const dependency = new Map([
  ['go.mod', 'module example.org/demo\n'],
  ['demo.go', 'package demo\n'],
])
// Module mode cannot load a root package named like a standard one.
const log = new Map([
  ['go.mod', 'module log\n\ngo 1.26\n'],
  ['main.go', 'package main\nfunc main() {}\n'],
  ['cmd/tool/main.go', 'package main\nfunc main() {}\n'],
])
const requests: Request[] = []
globalThis.fetch = async (input, init) => {
  const url = input instanceof Request ? input.url : String(input)
  if (
    url === './go.wasm' ||
    url === './pilot.wasm' ||
    url === './std.tar.gz' ||
    url === './go-versions.json'
  ) {
    return new Response(Bun.file(join(pilot, url)))
  }
  const { origin, pathname } = new URL(url, location.href)
  if (origin === 'https://proxy.golang.org') {
    requests.push(new Request(input, init))
    if (pathname.endsWith('.zip')) {
      // A storage redirect failed. The worker must reconstruct and verify the ZIP.
      throw new TypeError('Load failed')
    }
    if (pathname.endsWith('.mod')) {
      return new Response(dependency.get('go.mod'))
    }
    return Response.json({
      Version: 'v1.0.0',
      Time: '2000-01-01T00:00:00Z',
      Origin: { VCS: 'git', URL: 'https://github.com/example/demo', Hash: sha },
    })
  }
  const names = pathname.split('/')
  const project = names.includes('log') ? log : app
  const repo = names.includes('demo') ? dependency : project
  if (origin === 'https://api.github.com') {
    if (pathname.endsWith('/commits/HEAD')) {
      return Response.json({
        sha,
        commit: { tree: { sha }, committer: { date: '2000-01-01T00:00:00Z' } },
      })
    }
    const tree = [...repo].map(([path, data]) => ({
      path,
      type: 'blob',
      mode: '100644',
      size: data.length,
      sha: createHash('sha1')
        .update(`blob ${String(data.length)}\0${data}`)
        .digest('hex'),
    }))
    return Response.json({ tree, truncated: false })
  }
  if (origin === 'https://raw.githubusercontent.com') {
    const data = repo.get(pathname.split(`${sha}/`)[1] ?? '')
    assert.ok(data !== undefined)
    return new Response(data)
  }
  throw new Error(`Unexpected download: ${url}`)
}
let result = Promise.withResolvers<BuildResult>()
const checkpoints: number[] = []
Object.assign(globalThis, {
  location: worker,
  postMessage(message: BuildMessage) {
    if ('log' in message && message.percent !== undefined) {
      checkpoints.push(message.percent)
    } else if ('error' in message) {
      result.reject(new Error(message.error))
    } else if ('outputs' in message) {
      result.resolve(message)
    }
  },
})
async function scan(name: string) {
  // Each worker answers a single request. Bun 1.4 ignores a query in the import.
  Reflect.deleteProperty(createRequire(import.meta.url).cache, fileURLToPath(worker))
  await import(worker.href)
  globalThis.dispatchEvent(
    new MessageEvent('message', {
      data: { repository: `example/${name}`, directory: '', entry: '', ref: '', scripts: 'auto' },
    }),
  )
  return (await result.promise).outputs[0]
}
const output = await scan('app')
assert.ok(checkpoints.length > 1, 'Expected progress during checkout and scanning')
assert.ok(checkpoints.every((value, i) => value >= (checkpoints[i - 1] ?? 0) && value < 100))
assert.equal(output?.artifact.name, 'app.buildinfo.elf')
assert.ok(output.sbom)
assert.ok((await output.sbom.text()).includes('pkg:golang/example.org/demo@v1.0.0'))
assert.ok(requests.length > 0)
for (const request of requests) {
  assert.equal(request.headers.has('User-Agent'), false, request.url)
}
result = Promise.withResolvers<BuildResult>()
const other = await scan('log')
assert.ok(other)
assert.ok((await other.artifact.text()).includes('path\tlog/cmd/tool\n'))
process.stdout.write('Verified the scan-only Go artifact and module inventory.\n')
await checkGoList()
