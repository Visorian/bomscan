import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { buildFailure } from '../loader/build.ts'
import { directInventory, directSearch } from '../loader/direct-inventory.ts'
import { buildTarget } from '../loader/direct-target.ts'
import type { BuildResult } from '../pilot/messages.ts'
import { sourceInventory } from '../pilot/source-inventory.ts'

test('a failed Go download keeps diagnostics in the log without replaying progress', () => {
  const failure =
    'plugin/tls/acme.go:28:2: Get "https://proxy.golang.org/golang.org/x/net/@v/v0.65.0.zip": net/http: fetch() failed: TypeError: Load failed'
  const details = `${failure}\nplugin/trace/trace.go:22:2: another error`
  const result = buildFailure(new Error(`go: downloading golang.org/x/net v0.65.0\n${details}`))
  assert.deepEqual(result, {
    message: 'Could not download Go modules from proxy.golang.org. See the build log for details.',
    details,
  })
})

test('a proxy URL in another request’s query does not blame the Go proxy', () => {
  const message =
    'Get "https://example.org/?source=https://proxy.golang.org/module": net/http: fetch() failed: TypeError: Load failed'
  assert.deepEqual(buildFailure(new Error(message)), { message })
})

function output(): BuildResult {
  const bundle = JSON.stringify({
    bomFormat: 'CycloneDX',
    components: [{ purl: 'pkg:npm/prod@1.0.0' }],
  })
  const lock = JSON.stringify({
    packages: {
      'node_modules/prod': { version: '1.0.0' },
      'node_modules/tool': { version: '2.0.0', dev: true },
    },
  })
  const sha = 'a'.repeat(40)
  const files = new Map([['package-lock.json', new TextEncoder().encode(lock)]])
  const declared = sourceInventory(files, 'app', sha)
  if (!declared) {
    throw new Error('Missing lockfile inventory')
  }
  return {
    sha,
    outputs: [
      {
        artifact: new File([], 'app.tar'),
        scope: 'Bundle only.',
        sbom: new File([bundle], 'app.cdx.json'),
      },
      declared,
    ],
  }
}

test('a build deduplicates versions and keeps declared dev tools out of shipped findings', async () => {
  const { repository, packages } = await buildTarget('org/app', output())
  const scan = { repository, matches: packages.map((pkg) => ({ ...pkg, advisories: [] })) }
  assert.equal(packages.length, 2)
  assert.deepEqual(
    directSearch([scan], 'prod')
      .hits.map((hit) => hit.kind)
      .toSorted(),
    ['image', 'lockfile'],
  )
  const [tool] = directSearch([scan], 'tool').hits
  assert.equal(tool?.kind, 'lockfile')
  assert.equal(tool.path, 'package-lock.json')
  assert.equal(tool.versions[0]?.scope, 'dev')
  const [inventory] = directInventory([scan])
  assert.equal(inventory?.lockfiles.lockfiles[0]?.path, 'package-lock.json')
  const service = inventory.services[0]
  assert.equal(service?.lockfiles[0]?.path, 'package-lock.json')
  assert.deepEqual(
    service.declaredOnly.map((pkg) => pkg.name),
    ['tool'],
  )
  assert.ok(service.reference.includes('including development packages'))
})

test('a dependency-only build appears under Lockfiles only and remains searchable', async () => {
  const { outputs, sha } = output()
  const { repository, packages } = await buildTarget('org/app', { outputs: outputs.slice(1), sha })
  const scan = {
    repository,
    matches: packages.map((pkg) => Object.assign(pkg, { advisories: [] })),
  }
  const [inventory] = directInventory([scan])
  assert.equal(inventory?.images.state, 'missing')
  assert.deepEqual(inventory.services, [])
  assert.equal(inventory.lockfiles.lockfiles[0]?.path, 'package-lock.json')
  assert.deepEqual(
    directSearch([scan], 'prod').hits.map((hit) => hit.kind),
    ['lockfile'],
  )
})

const noInventory = /No SBOM was generated/u

test('an unscanned archive cannot stand in for a runtime inventory', async () => {
  const result = output()
  const missing = { artifact: new File([], 'rootfs.tar'), scope: 'No inventory available.' }
  result.outputs.unshift(missing)
  const { repository } = await buildTarget('org/app', result)
  assert.equal(repository.imageError, 'rootfs.tar: No inventory available.')
  assert.equal(repository.images[0]?.service, 'app.tar')
  assert.ok(repository.images[0].reference.includes('Bundle only.'))
  await assert.rejects(buildTarget('org/app', { ...result, outputs: [missing] }), noInventory)
})

test('a failed runtime assembly stays visible with only the executable available', async () => {
  const { outputs, sha } = output()
  const warning = 'Runtime assembly did not complete.'
  const input = await buildTarget('org/app', {
    outputs: outputs.slice(0, 1),
    sha,
    warnings: [warning],
  })
  assert.equal(input.repository.imageError, warning)
  assert.equal(input.packages.length, 1)
  const [inventory] = directInventory([{ repository: input.repository, matches: [] }])
  assert.equal(inventory?.images.error, warning)
})
