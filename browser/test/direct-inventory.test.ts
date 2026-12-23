import { test } from 'bun:test'
import assert from 'node:assert/strict'

import type { FeedRepository } from '../../shared/findings-model.ts'
import { directInventory, directSearch } from '../loader/direct-inventory.ts'
import type { BrowserRecord } from '../loader/direct-inventory.ts'
import { inventory, matchPackages } from '../loader/scan.ts'

const repository: FeedRepository = {
  repository: 'sample/api',
  artifactId: null,
  contract: null,
  ignores: [],
  imageState: 'none',
  imageError: null,
  images: [],
  importKind: null,
  matchedAt: 100,
  matchError: null,
  unresolved: 0,
  scannedAt: null,
  position: null,
  lockfiles: {
    checkedAt: 100,
    collected: true,
    complete: false,
    treeProblem: null,
    problem: null,
    lockfiles: [
      { path: 'web/bun.lock', state: 'read', problem: null, kept: false },
      { path: 'yarn.lock', state: 'unsupported', problem: 'Unsupported format', kept: false },
    ],
  },
}

test('lockfile search includes clean versions, keeps their scopes and preserves partial coverage', () => {
  const records: BrowserRecord[] = [
    {
      repository,
      matches: [
        {
          name: '@org/lib',
          ecosystem: 'npm',
          version: '1.0.0',
          advisories: ['OSV-1'],
          locations: [{ kind: 'lockfile', path: 'web/bun.lock', scope: 'runtime' }],
        },
        {
          name: '@org/lib',
          ecosystem: 'npm',
          version: '1.4.0',
          advisories: [],
          locations: [{ kind: 'lockfile', path: 'web/bun.lock', scope: 'dev' }],
        },
      ],
    },
  ]
  const [entry] = directInventory(records)
  assert.equal(entry?.images.state, 'missing')
  assert.deepEqual(entry.lockfiles, repository.lockfiles)
  assert.deepEqual(directSearch(records, '@org/lib@^1.2').hits, [
    {
      repository: 'sample/api',
      kind: 'lockfile',
      path: 'web/bun.lock',
      at: null,
      ecosystem: 'npm',
      name: '@org/lib',
      versions: [{ version: '1.4.0', scope: 'dev', advisories: [] }],
    },
  ])
})

test('imported service inventory and search agree on package versions and OSV IDs', async () => {
  const { packages } = inventory(
    {
      bomFormat: 'CycloneDX',
      components: [
        { purl: 'pkg:deb/debian/zlib@1.2.3?distro=debian-13.2' },
        { purl: 'pkg:golang/stdlib@go1.25.0' },
      ],
    },
    'worker',
  )
  const matches = await matchPackages(
    packages,
    new AbortController().signal,
    () => {},
    async () => Response.json({ results: [{ vulns: [{ id: 'OSV-1' }] }, {}] }),
  )
  const records: BrowserRecord[] = [
    {
      repository: {
        ...repository,
        repository: 'import:sample/api',
        imageState: 'read',
        contract: 'imported',
        importKind: 'local',
        lockfiles: { ...repository.lockfiles, collected: false, checkedAt: null, lockfiles: [] },
        images: [
          {
            service: 'worker',
            source: 'worker.cdx.json',
            reference: 'worker:v2',
            components: 2,
            unmatched: 0,
            computed: false,
            coverage: { complete: false, gaps: [] },
          },
        ],
      },
      matches,
    },
  ]
  const [entry] = directInventory(records)
  assert.equal(entry?.images.state, 'current')
  const service = entry.services[0]
  assert.equal(service?.drift.image.status, 'unknown')
  assert.deepEqual(service.coverage, { complete: false, gaps: [] })
  const os = service.undeclared.find((group) => group.origin === 'os')
  assert.equal(os?.packages[0]?.name, 'zlib')
  assert.deepEqual(os.packages[0].versions, [{ version: '1.2.3', advisories: ['OSV-1'] }])
  const [hit] = directSearch(records, 'stdlib@v1.25.0').hits
  assert.equal(hit?.at, 'worker:v2')
  assert.equal(hit.path, 'worker')
  assert.deepEqual(hit.versions, [{ version: '1.25.0', scope: null, advisories: [] }])
})
