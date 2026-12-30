import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import type { BuildRequest } from '../../shared/findings-model.ts'
import { dependencyInput } from '../pilot/dependency-input.ts'
import { download } from '../pilot/inputs.ts'
import type { BuildLog } from '../pilot/messages.ts'
import { checkout } from '../pilot/repository.ts'
import { mainPackage, targetFor } from '../pilot/target.ts'

const badDigest = /Integrity check failed/u
const badPath = /Invalid repository path/u
const choice = /cmd\/one, cmd\/two/u
const ambiguousRoot = /Choose a Go entry from \., cmd\/one/u
const badEntry = /single Go package/u
const sha = 'a'.repeat(40)
const tree = 'b'.repeat(40)
const request = {
  repository: 'https://github.com/example/project.git',
  ref: 'fix/next',
  directory: 'tools/',
  entry: '',
}
const text = new TextEncoder()
const source = 'package main\nfunc main() {}\n'
const blob = createHash('sha1')
  .update(`blob ${String(source.length)}\0${source}`)
  .digest('hex')

test('a moving branch resolves once and every selected file uses the resulting commit', async () => {
  const original = globalThis.fetch
  const urls: string[] = []
  const api = 'https://api.github.com/repos/example/project'
  const responses = [
    Response.json({
      sha,
      commit: { tree: { sha: tree }, committer: { date: '2026-03-22T09:30:55Z' } },
    }),
    Response.json({
      truncated: false,
      tree: [
        {
          path: 'tools/main code.go',
          type: 'blob',
          mode: '100755',
          size: source.length,
          sha: blob,
        },
        { path: 'tools2/skip.go', type: 'blob' },
      ],
    }),
    new Response(source),
  ]
  globalThis.fetch = async (input) => {
    urls.push(input instanceof Request ? input.url : String(input))
    const response = responses.shift()
    assert.ok(response)
    return response
  }
  try {
    const project = await checkout(request, () => {})
    assert.equal(project.sha, sha)
    assert.equal(project.time, '2026-03-22T09:30:55Z')
    assert.equal(project.name, 'tools')
    assert.deepEqual([...project.executables], ['main code.go'])
    assert.deepEqual([...project.files.keys()], ['main code.go'])
    assert.deepEqual(urls, [
      `${api}/commits/fix%2Fnext?per_page=1`,
      `${api}/git/trees/${tree}?recursive=1`,
      `https://raw.githubusercontent.com/example/project/${sha}/tools/main%20code.go`,
    ])
  } finally {
    globalThis.fetch = original
  }
})

const missingLock = /need Cargo.lock/u
const missingPins = /pinned requirements/u
const mixedRoots = /both Rust and Python/u
const missingEntry = /Missing uv.lock/u

test('Python tooling metadata keeps existing JavaScript defaults and workspace builds', () => {
  for (const script of ['index.js', 'src/main.ts', 'packages/web/package.json']) {
    assert.equal(dependencyInput(new Set(['pyproject.toml', script]), request), undefined)
  }
})

test('a project can select an explicit dependency input alongside existing build targets', () => {
  const paths = new Set(['Cargo.lock', 'uv.lock', 'package.json'])
  assert.equal(dependencyInput(paths, request), undefined)
  assert.equal(dependencyInput(paths, { ...request, entry: './Cargo.lock' }), 'Cargo.lock')
  paths.delete('package.json')
  assert.throws(() => dependencyInput(paths, request), mixedRoots)
  assert.equal(dependencyInput(paths, { ...request, entry: 'uv.lock' }), 'uv.lock')
  paths.delete('uv.lock')
  assert.throws(() => dependencyInput(paths, { ...request, entry: 'uv.lock' }), missingEntry)
  assert.equal(dependencyInput(paths, { ...request, scripts: 'run' }), 'Cargo.lock')
  assert.throws(() => dependencyInput(new Set(['Cargo.toml']), request), missingLock)
  assert.throws(() => dependencyInput(new Set(['pyproject.toml']), request), missingPins)
})

test('a Cargo scan reads only the selected project metadata at the resolved commit', async () => {
  const original = globalThis.fetch
  const inputs = new Map([
    ['Cargo.toml', '[package]\nname = "app"\nversion = "1.0.0"'],
    ['Cargo.lock', 'locks/pinned'],
    ['locks/pinned', 'version = 4'],
  ])
  const metadata = [
    Response.json({
      sha,
      commit: { tree: { sha: tree }, committer: { date: '2026-03-22T09:30:55Z' } },
    }),
    Response.json({
      truncated: false,
      tree: [
        ...Array.from(inputs, ([path, value]) => ({
          path: `tools/${path}`,
          type: 'blob',
          mode: path === 'Cargo.lock' ? '120000' : '100644',
          size: value.length,
          sha: createHash('sha1')
            .update(`blob ${String(value.length)}\0${value}`)
            .digest('hex'),
        })),
        { path: 'tools/vendor', type: 'commit' },
        { path: 'tools/huge.dat', type: 'blob', size: 300 * 1024 ** 2, sha: blob },
      ],
    }),
  ]
  globalThis.fetch = async (input) => {
    const response = metadata.shift()
    if (response) {
      return response
    }
    const url = input instanceof Request ? input.url : String(input)
    const value = inputs.get(url.slice(url.indexOf('/tools/') + '/tools/'.length))
    assert.ok(value !== undefined)
    return new Response(value)
  }
  try {
    const project = await checkout(request, () => {})
    assert.equal(project.input, 'Cargo.lock')
    assert.deepEqual([...project.files.keys()].toSorted(), ['Cargo.lock', 'Cargo.toml'])
    assert.equal(new TextDecoder().decode(project.files.get('Cargo.lock')), 'version = 4')
  } finally {
    globalThis.fetch = original
  }
})

test('rejects source paths outside the selected root and content that differs from the Git tree', async () => {
  await assert.rejects(
    checkout({ ...request, directory: '../other' }, () => {}),
    badPath,
  )
  await assert.rejects(download({ url: 'data:,tampered', blob, size: 8 }), badDigest)
})

test('a timed-out trace cannot start another package download', async () => {
  const pin = { url: 'data:,abc', sha512: createHash('sha512').update('abc').digest('base64') }
  const expired = new Error('trace expired')
  const signal = AbortSignal.abort(expired)
  await assert.rejects(download(pin, undefined, signal), expired)
})

test('checks npm tarballs against base64 SHA-512 pins', async () => {
  const pin = { url: 'data:,abc', sha512: createHash('sha512').update('abc').digest('base64') }
  assert.equal(new TextDecoder().decode(await download(pin)), 'abc')
  await assert.rejects(download({ ...pin, url: 'data:,changed' }), badDigest)
})

test('immutable GitHub and npm downloads need no second copy in Cache Storage', async () => {
  const writes: string[] = []
  const cache = {
    match: async () => null,
    put: async (key: string) => {
      writes.push(key)
    },
  }
  Object.assign(globalThis, { caches: { open: async () => cache } })
  try {
    const read = async () => new Response(source)
    await download({ url: `https://raw.githubusercontent.com/org/app/${sha}/main.go`, blob }, read)
    await download(
      {
        url: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
        sha512: createHash('sha512').update(source).digest('base64'),
      },
      read,
    )
    assert.deepEqual(writes, [])
  } finally {
    Reflect.deleteProperty(globalThis, 'caches')
  }
})

test('selects a single Go command and lets a Dockerfile or explicit entry resolve ambiguity', () => {
  const files = new Map([
    ['go.mod', text.encode('module example.test/cli')],
    ['main_test.go', text.encode(source)],
    ['cmd/one/start.go', text.encode(source)],
    ['tools.go', text.encode(`//go:build ignore\n\n${source}`)],
  ])
  assert.equal(targetFor(files, '').entry, '')
  assert.equal(mainPackage('/s/cmd/one\n'), './cmd/one')
  assert.equal(mainPackage('/s\n/s/cmd/one\n'), '.')
  assert.equal(mainPackage('/s\n', true), '.')
  assert.throws(() => mainPackage('/s\n/s/cmd/one\n', true), ambiguousRoot)
  files.set('cmd/two/start.go', text.encode(source))
  assert.throws(() => mainPackage('/s/cmd/two\n/s/cmd/one\n'), choice)
  const recipe = text.encode(JSON.stringify({ images: ['example/base:dev'], goEntry: './cmd/two' }))
  assert.deepEqual(targetFor(files, '', recipe), {
    language: 'Go',
    entry: './cmd/two',
    images: ['example/base:dev'],
  })
  assert.equal(targetFor(files, 'cmd/one', recipe).entry, './cmd/one')
  assert.equal(targetFor(files, 'web/main.tsx', recipe).language, 'JavaScript')
  assert.throws(() => targetFor(files, '../outside'), badEntry)
})

test('Automatic offers pnpm packages without fetching scripts or installed fixtures', async () => {
  const sources = {
    'package.json': '{"private":true,"scripts":{"build":"turbo run build"}}',
    'pnpm-workspace.yaml': 'packages: [packages/*]',
    'pnpm-lock.yaml': `lockfileVersion: '9.0'
importers:
  packages/a:
    dependencies:
      a: 1.0.0
  packages/b:
    dependencies:
      b: 2.0.0
`,
    'packages/a/package.json': '{"name":"@app/a"}',
    'packages/b/package.json': '{"name":"b"}',
    'packages/a/test/node_modules/fake/package.json': '{}',
    'scripts/build.js': '',
  }
  const project = await readLinks({}, '', sources)
  assert.deepEqual(
    project.workspace?.options.map(({ name }) => name),
    ['@app/a', 'b'],
  )
  const full = await readLinks({}, '', sources, undefined, 'run')
  assert.deepEqual(full.workspace?.options, project.workspace.options)
  const complete = await readLinks({}, '', sources, undefined, 'skip')
  assert.equal(complete.workspace, undefined)
  assert.equal(complete.files.has('scripts/build.js'), true)
  assert.equal(project.files.has('scripts/build.js'), false)
  assert.equal(project.files.has('packages/a/test/node_modules/fake/package.json'), false)
  const explicit = await readLinks({}, 'scripts/build.js', sources)
  assert.equal(explicit.workspace, undefined)
  assert.equal(explicit.files.has('scripts/build.js'), true)
  const app = await readLinks({}, '', {
    ...sources,
    'package.json': '{"private":true,"main":"scripts/build.js"}',
  })
  assert.equal(app.workspace, undefined)
  assert.equal(app.files.has('scripts/build.js'), true)
})

test('Automatic offers a public pnpm root and runtime importers outside apps and packages', async () => {
  const sources = {
    'package.json':
      '{"name":"module","private":false,"main":"./dist/module.mjs","dependencies":{"lib":"1.0.0"}}',
    'src/module.ts': 'export default {}',
    'pnpm-workspace.yaml': 'packages: [client, docs, examples/*]',
    'pnpm-lock.yaml': `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lib: 1.0.0
  client: {}
  docs:
    dependencies:
      docs-lib: 2.0.0
  examples/playground:
    dependencies:
      demo: 3.0.0
`,
    'client/package.json': '{"name":"client"}',
    'docs/package.json': '{"name":"docs"}',
    'examples/playground/package.json': '{"name":"playground"}',
    'test/fixture/package.json': '{"name":"fixture"}',
  }
  const project = await readLinks({}, '', sources)
  assert.deepEqual(project.workspace?.options, [
    { name: 'docs', path: 'docs' },
    { name: 'module', path: '.' },
    { name: 'playground', path: 'examples/playground' },
  ])
  assert.ok(project.files.has('src/module.ts'))
  assert.equal((await readLinks({}, 'src/module.ts', sources)).workspace, undefined)
  assert.equal(
    (await readLinks({}, '', { ...sources, Dockerfile: 'FROM scratch' })).workspace,
    undefined,
  )
  assert.equal(
    (await readLinks({}, '', { ...sources, 'dist/module.mjs': 'export default {}' })).workspace,
    undefined,
  )
  assert.equal(
    (
      await readLinks({}, '', {
        ...sources,
        'package.json': '{"name":"module","scripts":{"build":"tsc"}}',
      })
    ).workspace,
    undefined,
  )
})

async function readLinks(
  links: Record<string, string>,
  // Image recipe checkouts have no entry.
  entry: string | null = '',
  sources?: Record<string, string>,
  log: BuildLog = () => {},
  scripts: BuildRequest['scripts'] = 'auto',
) {
  const original = globalThis.fetch
  const files = new Map([
    ...Object.entries(sources ?? { 'cmd/app/main.go': source }),
    ...Object.entries(links),
  ])
  const responses = [
    Response.json({
      sha,
      commit: { tree: { sha: tree }, committer: { date: '2026-03-22T09:30:55Z' } },
    }),
    Response.json({
      truncated: false,
      tree: [...files].map(([path, value]) => ({
        path,
        type: 'blob',
        mode: Object.hasOwn(links, path) ? '120000' : '100644',
        size: value.length,
        sha: createHash('sha1')
          .update(`blob ${String(value.length)}\0${value}`)
          .digest('hex'),
      })),
    }),
  ]
  globalThis.fetch = async (input) => {
    const url = input instanceof Request ? input.url : String(input)
    return responses.shift() ?? new Response(files.get(url.split(`/${sha}/`)[1] ?? ''))
  }
  try {
    const { repository, ref } = request
    const recipe = { repository, ref, directory: '' }
    return await checkout(entry === null ? recipe : { ...recipe, entry, scripts }, log)
  } finally {
    globalThis.fetch = original
  }
}

const circular = /cycle/iu
const outside = /leaves the project/u
const invalidLink = /does not point to a regular project file/u

test('resolves link chains independent of fetch order', async () => {
  const project = await readLinks({ a: 'b', b: 'cmd/app/main.go' })
  assert.equal(new TextDecoder().decode(project.files.get('a')), source)
})

for (const entry of ['', 'cmd/app']) {
  test(`omits and logs unusable links with entry "${entry}"`, async () => {
    const skipped: string[] = []
    const project = await readLinks(
      {
        '.claude/skills': '../cmd',
        'assets/logo.svg': 'missing.svg',
        'test/parent': '../../outside',
        'test/root': '/etc/passwd',
        'loop/a': 'b',
        'loop/b': 'a',
        'usable.go': 'cmd/app/main.go',
      },
      entry,
      undefined,
      (message) => {
        if (message.startsWith('Skipped ')) {
          skipped.push(message)
        }
      },
    )
    assert.deepEqual([...project.files.keys()].toSorted(), ['cmd/app/main.go', 'usable.go'])
    assert.deepEqual(skipped.toSorted(), [
      'Skipped .claude/skills. Source link .claude/skills does not point to a regular project file.',
      'Skipped assets/logo.svg. Source link assets/logo.svg does not point to a regular project file.',
      'Skipped loop/a. Source link cycle at loop/a.',
      'Skipped loop/b. Source link cycle at loop/b.',
      'Skipped test/parent. Source link test/parent leaves the project.',
      'Skipped test/root. Source link test/root leaves the project.',
    ])
  })
}

test('rejects unusable links behind a selected entry', async () => {
  await assert.rejects(readLinks({ alias: 'cmd' }, './alias/app'), invalidLink)
  await assert.rejects(readLinks({ 'main.ts': '../main.ts' }, 'cmd/app, main.ts'), outside)
  await assert.rejects(readLinks({ 'main.ts': 'b', b: 'main.ts' }, 'main.ts'), circular)
  await assert.rejects(readLinks({ 'cmd/app/extra.go': 'missing.go' }, 'cmd/app/'), invalidLink)
  await assert.rejects(readLinks({ 'extra.go': 'missing.go' }, '.'), invalidLink)
  await assert.rejects(readLinks({ 'extra.go': 'missing.go' }, './'), invalidLink)
})

test('rejects unusable links to files that decide what to scan', async () => {
  await assert.rejects(readLinks({ 'go.mod': 'cmd' }, 'cmd/app'), invalidLink)
  await assert.rejects(readLinks({ 'go.sum': 'missing' }), invalidLink)
  await assert.rejects(readLinks({ Dockerfile: '../Dockerfile' }), outside)
  await assert.rejects(readLinks({ 'Cargo.lock': 'missing' }, 'Cargo.lock'), invalidLink)
})

test('rejects unusable links to the vendored module list only in Go projects', async () => {
  const sources = { 'go.mod': 'module app', 'main.go': source, 'lib/modules.txt': '# a v1.0.0' }
  await assert.rejects(readLinks({ 'vendor/modules.txt': 'missing' }, '', sources), invalidLink)
  await assert.rejects(readLinks({ vendor: 'lib' }, '', sources), invalidLink)
  const project = await readLinks({ vendor: 'lib' }, '', { 'index.js': '', 'lib/a.js': '' })
  assert.equal(project.files.has('vendor'), false)
})

test('rejects unusable links in an image recipe checkout', async () => {
  await assert.rejects(readLinks({ 'rootfs.tar.gz': 'missing' }, null), invalidLink)
})

const interrupted = /raw\.githubusercontent\.com.*verified files/iu
const interruptedRequest = async (): Promise<Response> => {
  throw new TypeError('Failed to fetch')
}
test('identifies a failed file host and explains how to resume a large checkout', async () => {
  await assert.rejects(
    download(
      { url: 'https://raw.githubusercontent.com/example/project/file', blob },
      interruptedRequest,
    ),
    interrupted,
  )
})

test('respects the Dockerfile script only for automatic builds', () => {
  const recipe = text.encode(JSON.stringify({ script: 'assemble:web' }))
  const files = new Map<string, Uint8Array>()
  assert.equal(targetFor(files, '', recipe).script, 'assemble:web')
  assert.equal(targetFor(files, 'manual.ts', recipe).script, undefined)
})

test('an explicit pnpm install reads workspace manifests and skips Docker and source files', async () => {
  const project = await readLinks({}, './pnpm-lock.yaml', {
    'package.json': '{"dependencies":{"lib":"workspace:*"}}',
    'pnpm-workspace.yaml': 'packages: [libs/*]',
    'pnpm-lock.yaml': "lockfileVersion: '9.0'",
    'libs/lib/package.json': '{"name":"lib"}',
    'node_modules/dev/package.json': '{}',
    Dockerfile: 'FROM node:alpine',
    'src/app.ts': '',
  })
  assert.deepEqual([...project.files.keys()].toSorted(), [
    'libs/lib/package.json',
    'package.json',
    'pnpm-lock.yaml',
    'pnpm-workspace.yaml',
  ])
})
