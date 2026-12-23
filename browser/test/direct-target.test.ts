import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { array, fields } from '../../shared/json.ts'
import { buildTarget, localTarget } from '../loader/direct-target.ts'

const sbom = { bomFormat: 'CycloneDX', specVersion: '1.6', components: [] }
const platform = { os: 'linux', architecture: 'arm64', variant: 'v8' }
const complete = { complete: true }
const partial = {
  complete: false,
  gaps: [{ code: 'unsupported-classifier', classifier: 'postgres' }],
}
const generator = { name: 'bomscan-browser', version: '0.0.0-dev' }
const notChecked = { signature: 'not-checked', transparencyLog: 'not-checked' }

/** The bundle's images without their SBOMs, once the bundle names its writer. */
function records(document: unknown) {
  const bundle = fields(document)
  assert.equal(bundle.get('schema'), 'bomscan.sboms/v1')
  assert.deepEqual(bundle.get('generator'), generator)
  return array(bundle.get('images')).map((image) => {
    const { sbom: embedded, ...record } = Object.fromEntries(fields(image))
    assert.deepEqual(embedded, sbom)
    return record
  })
}

test('a combined import states what the browser established and keeps what bundles claim', () => {
  const claimed = {
    service: 'api',
    reference: 'registry.example/api@sha256:1',
    digest: 'sha256:1',
    source: 'attestation',
    generator: { name: 'bomscan-image-sbom', version: '1.0.0' },
    platform: { os: 'linux', architecture: 'amd64' },
    coverage: partial,
    verification: { signature: 'verified', transparencyLog: 'verified' },
  }
  const earlier = {
    service: 'web',
    reference: 'abc · Bundle only.',
    source: 'Direct browser build',
  }
  const { document, repository } = localTarget({
    target: 'demo',
    items: [
      {
        document: sbom,
        service: 'app',
        source: 'archive',
        record: { platform, coverage: complete },
      },
      { document: sbom, service: 'old', source: 'archive' },
      { document: sbom, service: 'lib' },
      { document: { schema: 'bomscan.sboms/v1', images: [{ ...claimed, sbom }] } },
      { document: { schema: 'bomscan.sboms/v1', images: [{ ...earlier, sbom }] } },
    ],
  })
  const written = { generator, verification: notChecked }
  assert.deepEqual(records(document), [
    {
      service: 'app',
      reference: 'app',
      source: 'engine',
      platform,
      coverage: complete,
      ...written,
    },
    { service: 'old', reference: 'old', source: 'engine', ...written },
    { service: 'lib', reference: 'lib', source: 'file', ...written },
    { ...claimed, verification: { ...claimed.verification, supplied: true } },
    { ...earlier, source: 'engine' },
  ])
  // The dashboard still shows how each SBOM was made.
  assert.deepEqual(
    repository.images.map((image) => image.source),
    ['bomscan Wasm', 'bomscan Wasm', 'file', 'attestation', 'Direct browser build'],
  )
  assert.deepEqual(
    repository.images.map((image) => image.coverage),
    [
      { complete: true, gaps: [] },
      null,
      null,
      {
        complete: false,
        gaps: [{ code: 'unsupported-classifier', classifier: 'postgres', ecosystem: null }],
      },
      null,
    ],
  )
})

test('a build writes a source code and shows its label', async () => {
  const { document, repository } = await buildTarget('org/app', {
    outputs: [
      {
        artifact: new File([], 'app'),
        sbom: new File([JSON.stringify(sbom)], 'app.cdx.json'),
        scope: 'Executable only.',
      },
    ],
    sha: 'abc',
  })
  assert.deepEqual(records(document), [
    {
      service: 'app',
      reference: 'abc · Executable only.',
      source: 'engine',
      generator,
      verification: notChecked,
    },
  ])
  assert.equal(repository.images[0]?.source, 'Direct browser build')
})
