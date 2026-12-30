import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { parse, string } from '../../shared/json.ts'
import { buildTarget } from '../loader/direct-target.ts'
import { matchPackages } from '../loader/scan.ts'
import { dependencyBuild } from '../pilot/dependency-build.ts'
import type { DependencyInput } from '../pilot/dependency-input.ts'
import { sha256 } from '../pilot/inputs.ts'

const sha = 'a'.repeat(40)
const text = new TextEncoder()
const noPins = /No supported pinned packages/u
const savedGaps = /pe-dotnet-binary.*Skipped 1 unsupported entry/u
const invalidJSON = /Check the JSON syntax/u

async function scanLock(file: DependencyInput, files: ReadonlyMap<string, Uint8Array>) {
  const { outputs } = await dependencyBuild(file, files, 'app', sha, () => {})
  const [output] = outputs
  assert.ok(output && outputs.length === 1)
  return output
}

async function build(file: DependencyInput, data: string) {
  return await scanLock(file, new Map([[file, text.encode(data)]]))
}

test('only exact public dependencies reach OSV and the SBOM retains coverage at the commit', async () => {
  const python = await build('requirements.txt', 'My_App==1.0+local\nmy.app==1.0+local\nother>=2\n')
  const cargo = new Map([
    [
      'Cargo.toml',
      text.encode('[package]\nname = "app"\nversion = "1.0.0"\n[dev-dependencies]\ntool = "1"'),
    ],
    [
      'Cargo.lock',
      text.encode(`version = 4
[[package]]
name = "app"
version = "1.0.0"
dependencies = [
  "my_crate",
  "tool",
]
[[package]]
name = "my_crate"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "tool"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`),
    ],
  ])
  const rust = await scanLock('Cargo.lock', cargo)
  assert.ok(rust.scope.includes('Partial'))
  const queries = await Promise.all(
    [python, rust].map(async (output) => {
      const { packages, repository, document } = await buildTarget('org/app', {
        outputs: [output],
        sha,
      })
      assert.equal(repository.imageError, output.scope)
      assert.equal(repository.lockfiles.complete, false)
      assert.equal(repository.imageState, 'none')
      assert.equal(packages.length, 1)
      assert.deepEqual(packages[0]?.locations, [
        { kind: 'lockfile', path: output.artifact.name, scope: null },
      ])
      assert.ok(JSON.stringify(document).includes(sha))
      assert.ok(JSON.stringify(document).includes(output.scope))
      let body: unknown
      await matchPackages(
        packages,
        new AbortController().signal,
        () => {},
        async (_url, init) => {
          body = parse(string(init.body))
          return Response.json({ results: [{}] })
        },
      )
      return body
    }),
  )
  assert.deepEqual(queries, [
    {
      queries: [{ package: { ecosystem: 'PyPI', name: 'my-app' }, version: '1.0+local' }],
    },
    {
      queries: [{ package: { ecosystem: 'crates.io', name: 'my_crate' }, version: '2.0.0' }],
    },
  ])
})

test('reads uv and Poetry TOML with the production dependencies from each lock', async () => {
  const files = new Map([
    ['pyproject.toml', text.encode("[project]\nname = 'project'")],
    [
      'uv.lock',
      text.encode(`version = 1
[[package]]
name = "project"
source = { editable = "." }
dependencies = [{ name = "httpx" }]
[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://pypi.org/simple" }
`),
    ],
  ])
  const uv = await scanLock('uv.lock', files)
  const poetry = await build(
    'poetry.lock',
    `[[package]]
name = "httpx"
version = "0.28.1"
groups = ["main"]
[[package]]
name = "pytest"
version = "8.0.0"
groups = ["dev"]
`,
  )
  for (const inventory of [uv, poetry]) {
    assert.deepEqual(Array.from(inventory.declarations?.keys() ?? []), ['pkg:pypi/httpx@0.28.1'])
  }
})

function component(name: string, version: string) {
  return { type: 'library', name, version, purl: `pkg:pypi/${name}@${version}` }
}

test('verified wheels add their vendored packages and keep gaps in the saved scan', async () => {
  const bytes = text.encode('wheel')
  const digest = await sha256(bytes)
  const lock = `[[package]]
name = "tool"
version = "1.0"
groups = ["main"]
files = [{file = "tool-1.0-py3-none-any.whl", hash = "sha256:${digest}"}]
[[package]]
name = "private"
version = "2"
groups = ["main"]
[package.source]
type = "legacy"
url = "https://example.org/simple"
`
  const url = 'https://files.pythonhosted.org/packages/tool-1.0-py3-none-any.whl'
  const saved = globalThis.fetch
  try {
    globalThis.fetch = async (input) =>
      (input instanceof Request ? input.url : String(input)) === url
        ? new Response(bytes)
        : Response.json({
            urls: [
              {
                packagetype: 'bdist_wheel',
                filename: 'tool-1.0-py3-none-any.whl',
                url,
                size: bytes.length,
                digests: { sha256: digest },
              },
            ],
          })
    const result = await dependencyBuild(
      'poetry.lock',
      new Map([['poetry.lock', text.encode(lock)]]),
      'app',
      sha,
      () => {},
      '3.14',
      async () =>
        text.encode(
          JSON.stringify({
            sbom: {
              bomFormat: 'CycloneDX',
              specVersion: '1.6',
              components: [component('tool', '1.0'), component('vendored', '3')],
            },
            coverage: {
              complete: false,
              gaps: [{ code: 'unsupported-ecosystem', ecosystem: 'pe-dotnet-binary' }],
            },
          }),
        ),
    )
    const { packages, repository } = await buildTarget('org/app', { ...result, sha })
    assert.deepEqual(packages.map((pkg) => pkg.name).toSorted(), ['tool', 'vendored'])
    // The lock declares only its own pins.
    const declared = result.outputs.find((output) => output.declarations)
    assert.deepEqual([...(declared?.declarations?.keys() ?? [])], ['pkg:pypi/tool@1.0'])
    assert.match(repository.imageError ?? '', savedGaps)
    assert.equal(repository.lockfiles.complete, false)
  } finally {
    globalThis.fetch = saved
  }
})

test('requirements keep ASCII pins under non-UTF-8 comments and include resolved dependencies', async () => {
  const file = 'requirements.txt'
  const bytes = Uint8Array.of(
    ...text.encode('# coding: latin-1\n# caf'),
    0xe9,
    ...text.encode('\nrequests==2.32.3\n'),
  )
  const saved = globalThis.fetch
  try {
    globalThis.fetch = async (input) => {
      const first = (input instanceof Request ? input.url : String(input)).includes(
        '/requests/2.32.3/',
      )
      return Response.json({
        info: {
          name: first ? 'requests' : 'urllib3',
          version: first ? '2.32.3' : '2.6.1',
          requires_dist: first ? ['urllib3>=1.26'] : [],
          requires_python: '>=3.9',
          yanked: false,
        },
      })
    }
    const result = await scanLock(file, new Map([[file, bytes]]))
    assert.deepEqual(Array.from(result.declarations?.keys() ?? []), [
      'pkg:pypi/requests@2.32.3',
      'pkg:pypi/urllib3@2.6.1',
    ])
  } finally {
    globalThis.fetch = saved
  }
})

test('rejects invalid metadata and unpinned lists without reporting a clean scan', async () => {
  await assert.rejects(build('Pipfile.lock', '{bad json'), invalidJSON)
  await assert.rejects(build('requirements.txt', 'flask>=1.0'), noPins)
  await assert.rejects(
    build('Cargo.lock', 'version = 4\nsource = "private'),
    (error: unknown) =>
      error instanceof Error &&
      error.message.includes('Cargo.lock at line 2') &&
      !error.message.includes('private'),
  )
})
