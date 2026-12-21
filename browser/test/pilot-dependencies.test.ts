import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { parse, string } from '../../shared/json.ts'
import { buildTarget } from '../loader/direct-target.ts'
import { matchPackages } from '../loader/scan.ts'
import { dependencyBuild } from '../pilot/dependency-build.ts'
import type { DependencyInput } from '../pilot/dependency-input.ts'

const sha = 'a'.repeat(40)
const text = new TextEncoder()
const noPins = /No supported pinned packages/u
const invalidJSON = /Check the JSON syntax/u

function build(file: DependencyInput, data: string) {
  return dependencyBuild(file, new Map([[file, text.encode(data)]]), 'app', sha, () => {})
}

test('only exact public dependencies reach OSV and the SBOM retains coverage at the commit', async () => {
  const python = build('requirements.txt', 'My_App==1.0+local\nmy.app==1.0+local\nother>=2\n')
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
  const rust = dependencyBuild('Cargo.lock', cargo, 'app', sha, () => {})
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

test('reads uv and Poetry TOML with the production dependencies from each lock', () => {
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
  const uv = dependencyBuild('uv.lock', files, 'app', sha, () => {})
  const poetry = build(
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

test('a non-UTF-8 comment in requirements.txt keeps ASCII pins readable', () => {
  const file = 'requirements.txt'
  const bytes = Uint8Array.of(
    ...text.encode('# coding: latin-1\n# caf'),
    0xe9,
    ...text.encode('\nrequests==2.32.3\n'),
  )
  const result = dependencyBuild(file, new Map([[file, bytes]]), 'app', sha, () => {})
  assert.deepEqual(Array.from(result.declarations?.keys() ?? []), ['pkg:pypi/requests@2.32.3'])
})

test('rejects invalid metadata and unpinned lists without reporting a clean scan', () => {
  assert.throws(() => build('Pipfile.lock', '{bad json'), invalidJSON)
  assert.throws(() => build('requirements.txt', 'flask>=1.0'), noPins)
  assert.throws(
    () => build('Cargo.lock', 'version = 4\nsource = "private'),
    (error: unknown) =>
      error instanceof Error &&
      error.message.includes('Cargo.lock at line 2') &&
      !error.message.includes('private'),
  )
})
