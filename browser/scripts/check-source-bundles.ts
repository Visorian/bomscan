// Scan JavaScript and Go projects in the packaged worker without JSPI. Only the
// esbuild archive comes from the network, because its checksum pins the original.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

import type { BuildMessage, BuildResult } from '../pilot/messages.ts'
import { project, registry, textFiles } from '../test/npm-fixture.ts'

const worker = new URL('../dist/pilot/run.js', import.meta.url)
const npm = await registry()
// The worker may load nothing else from the site, least of all the guest and its libraries.
const site = new Set(['go.wasm', 'pilot.wasm', 'std.tar.gz', 'go-versions.json'])
const packageManager = 'pnpm@11.2.3'
const imported = 'import "../../src/index.ts"\nimport "@/generated"\nexport const GET = 1\n'
const repositories: Record<string, ReadonlyMap<string, Uint8Array>> = {
  bundle: project(npm.lock, {
    packageManager,
    exports: './dist/index.mjs',
    scripts: { build: 'tsc' },
  }),
  broken: project(
    npm.lock,
    { packageManager, exports: './dist/index.mjs', scripts: { build: 'tsc' } },
    { 'src/index.ts': 'import "./generated"\n' },
  ),
  pinned: project(npm.lock, {
    packageManager,
    exports: './dist/index.mjs',
    scripts: { build: 'node generate.mjs && tsc' },
  }),
  unresolved: project(npm.lock.replace('two:', 'other:'), {
    packageManager,
    exports: './dist/index.mjs',
    scripts: { build: 'node generate.mjs && tsc' },
  }),
  install: project(
    npm.lock,
    { packageManager, private: true, dependencies: { next: '16.0.0' } },
    { 'app/api/route.ts': imported },
  ),
  go: textFiles({
    'go.mod': 'module example.org/app\n\ngo 1.26\n',
    'cmd/tool/main.go': 'package main\nimport _ "net/http"\nfunc main() {}\n',
  }),
}

const unexpected: string[] = []
const network = globalThis.fetch
const sha = 'a'.repeat(40)
function respond(url: string) {
  const local = url.startsWith('./') ? url.slice(2) : ''
  if (site.has(local)) {
    return new Response(Bun.file(fileURLToPath(new URL(local, worker))))
  }
  const tarball = npm.tarballs.get(url)
  if (tarball) {
    return new Response(tarball)
  }
  const { origin, pathname } = new URL(url, worker)
  const files = repositories[pathname.split('/').find((part) => part in repositories) ?? '']
  if (files && origin === 'https://raw.githubusercontent.com') {
    const data = files.get(pathname.split(`${sha}/`)[1] ?? '')
    return data && new Response(data.slice())
  }
  if (files && origin === 'https://api.github.com') {
    if (pathname.endsWith('/commits/HEAD')) {
      const commit = { tree: { sha }, committer: { date: '2000-01-01T00:00:00Z' } }
      return Response.json({ sha, commit })
    }
    const tree = [...files].map(([path, data]) => ({
      path,
      type: 'blob',
      mode: '100644',
      size: data.length,
      sha: createHash('sha1')
        .update(`blob ${String(data.length)}\0`)
        .update(data)
        .digest('hex'),
    }))
    return Response.json({ tree, truncated: false })
  }
  return null
}
globalThis.fetch = async (input, init) => {
  const url = input instanceof Request ? input.url : String(input)
  if (url.startsWith('https://registry.npmjs.org/esbuild-wasm/-/')) {
    return await network(input, init)
  }
  const response = respond(url)
  if (!response) {
    unexpected.push(url)
    throw new Error(`Unexpected download: ${url}`)
  }
  return response
}

let result = Promise.withResolvers<BuildResult>()
let messages: string[] = []
Object.assign(globalThis, {
  location: worker,
  postMessage(message: BuildMessage) {
    if ('log' in message) {
      messages.push(message.log)
    } else if ('error' in message) {
      result.reject(new Error(message.error))
    } else if ('outputs' in message) {
      result.resolve(message)
    }
  },
})
for (const name of ['Suspending', 'promising']) {
  Reflect.deleteProperty(WebAssembly, name)
}

// The worker script accepts one scan. Import it again for the next one, which then
// runs with the globals that the last one left. Bun 1.4 ignores a query in the import.
async function scan(name: string) {
  Reflect.deleteProperty(createRequire(import.meta.url).cache, fileURLToPath(worker))
  await import(worker.href)
  result = Promise.withResolvers()
  messages = []
  globalThis.dispatchEvent(
    new MessageEvent('message', {
      data: { repository: `example/${name}`, directory: '', entry: '', ref: '', scripts: 'auto' },
    }),
  )
  const { outputs } = await result.promise
  assert.ok(
    !messages.some((message) => message.includes('guest')),
    `${name} mentions the guest: ${messages.join('\n')}`,
  )
  return await Promise.all(
    outputs.map(async ({ sbom, scope }) => {
      assert.ok(sbom)
      const purls = [...(await sbom.text()).matchAll(/"purl": ?"(pkg:(?:npm|golang)\/[^"?]+)/gu)]
      return { purls: [...new Set(purls.map(([, purl = '']) => purl))].toSorted(), scope }
    }),
  )
}

const packages = [
  'pkg:npm/%40scope/widget@1.0.0',
  'pkg:npm/dup@1.0.0',
  'pkg:npm/dup@2.0.0',
  'pkg:npm/host@1.0.0',
  'pkg:npm/host@2.0.0',
  'pkg:npm/plugin@1.0.0',
  'pkg:npm/two@1.0.0',
]
async function checkGo() {
  const [output] = await scan('go')
  assert.ok(output)
  assert.ok(output.purls.some((purl) => purl.startsWith('pkg:golang/stdlib@')))
}
const [library, ...others] = await scan('bundle')
assert.deepEqual(library?.purls, packages)
assert.equal(library.scope, 'Scanned the source bundle for src/index.ts.')
assert.equal(others.length, 0)
await checkGo()
await assert.rejects(scan('broken'), /Could not resolve "\.\/generated"/u)
await checkGo()
const [source, dependencies] = await scan('pinned')
assert.deepEqual(source?.purls, packages)
// The bundle leaves `unused` out, but the library still installs it.
assert.deepEqual(dependencies?.purls, [...packages, 'pkg:npm/unused@1.0.0'])
await assert.rejects(scan('unresolved'), /^Error: Could not follow the runtime dependencies/u)
const [routes] = await scan('install')
assert.deepEqual(routes?.purls, packages)
assert.ok(messages.some((message) => message.endsWith('Leaving next, @/generated external.')))
assert.deepEqual(unexpected, [])
process.stdout.write('Verified source bundles and Go scans in one worker without JSPI.\n')
