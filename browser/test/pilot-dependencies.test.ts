import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { parse, string } from '../../shared/json.ts'
import { buildTarget } from '../loader/direct-target.ts'
import { matchPackages } from '../loader/scan.ts'
import { dependencyBuild } from '../pilot/dependency-build.ts'
import { dependencyInventory } from '../pilot/lock-inventory.ts'

const sha = 'a'.repeat(40)
const text = new TextEncoder()
const noPins = /No supported pinned packages/u
const invalidJSON = /Check the JSON syntax/u

test('only exact public dependencies reach OSV and the SBOM retains coverage at the commit', async () => {
  const file = 'requirements.txt'
  const bytes = text.encode('My_App==1.0+local\nmy.app==1.0+local\nother>=2\n')
  const python = await dependencyBuild(file, new Map([[file, bytes]]), 'app', sha, () => {})
  const rust = dependencyInventory('Cargo.lock', text.encode('version = 4'), 'app', sha, {
    packages: [{ name: 'my_crate', version: '2.0.0' }],
    skipped: 0,
    coverage: 'All targets.',
  })
  const queries = await Promise.all(
    [python, rust].map(async (output) => {
      const { packages, repository, document } = await buildTarget('org/app', {
        outputs: [output],
        sha,
      })
      assert.equal(repository.imageError, output === rust ? null : output.scope)
      assert.equal(repository.lockfiles.complete, output === rust)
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

test('rejects invalid metadata and unpinned lists without reporting a clean scan', async () => {
  await assert.rejects(
    dependencyBuild(
      'Pipfile.lock',
      new Map([['Pipfile.lock', text.encode('{bad json')]]),
      'app',
      sha,
      () => {},
    ),
    invalidJSON,
  )
  await assert.rejects(
    dependencyBuild(
      'requirements.txt',
      new Map([['requirements.txt', text.encode('flask>=1.0')]]),
      'app',
      sha,
      () => {},
    ),
    noPins,
  )
})
