import { expect, it } from 'vitest'
import { createSSRApp } from 'vue'
import type { Component } from 'vue'
import { renderToString } from 'vue/server-renderer'

import type { ServiceComparison } from '../../server/inventory.ts'
import type { Coverage } from '../../shared/coverage.ts'
import type { FeedRepository } from '../../shared/findings-model.ts'
import { findingCounts } from '../utils/findings-filters.ts'
import NoFindings from './findings/NoFindings.vue'
import RepositoryList from './findings/RepositoryList.vue'
import InventoryService from './inventory/InventoryService.vue'

const MARKUP = /<!--.*?-->|<[^>]+>/gu
const SPACE = /\s+/gu
const complete: Coverage = { complete: true, gaps: [] }
const incomplete: Coverage = {
  complete: false,
  gaps: [
    { classifier: 'postgres', code: 'unsupported-classifier', ecosystem: null },
    { classifier: null, code: 'unsupported-ecosystem', ecosystem: 'java-archive' },
  ],
}

/** The text a component shows, without its markup. */
async function textOf(component: Component, props: Record<string, unknown>): Promise<string> {
  const html = await renderToString(createSSRApp(component, props))
  return html.replaceAll(MARKUP, '').replaceAll('&#39;', "'").replaceAll(SPACE, ' ')
}

/** A repository whose match found nothing in the `db` image. */
function repository(coverage: Coverage | null): FeedRepository {
  return {
    artifactId: 1,
    contract: 'bomscan-sboms.json',
    ignores: [],
    imageError: null,
    imageState: 'read',
    images: [
      {
        components: 45,
        computed: false,
        coverage,
        reference: 'registry.example/db:1',
        service: 'db',
        source: 'engine',
        unmatched: 0,
      },
    ],
    importKind: null,
    lockfiles: {
      checkedAt: 1,
      collected: true,
      complete: true,
      lockfiles: [],
      problem: null,
      treeProblem: null,
    },
    matchError: null,
    matchedAt: 1,
    position: null,
    repository: 'acme/app',
    scannedAt: 1,
    unresolved: 0,
  }
}

async function emptyResult(coverage: Coverage | null): Promise<string> {
  return await textOf(NoFindings, { incomplete: false, repositories: [repository(coverage)] })
}

async function repositoryList(coverage: Coverage | null): Promise<string> {
  const repositories = [repository(coverage)]
  return await textOf(RepositoryList, {
    counts: findingCounts([], repositories),
    picked: null,
    refreshTarget: null,
    refreshing: false,
    repositories,
  })
}

async function inventoryService(coverage: Coverage | null): Promise<string> {
  const drift = { entries: [], reason: 'No lockfile.', status: 'unknown' } as const
  const service: ServiceComparison = {
    computed: null,
    counts: { components: 45, own: 0, withoutIdentity: 0 },
    coverage,
    declaredOnly: [],
    digest: null,
    drift: { branch: drift, image: drift },
    lockfiles: [],
    mapping: { effective: null, label: 'every lockfile', source: 'none' },
    reference: 'registry.example/db:1',
    service: 'db',
    undeclared: [],
  }
  return await textOf(InventoryService, { service })
}

it('shows no clean result for an incomplete image, and discloses unknown coverage', async () => {
  const unknown = "Some image SBOMs don't say whether they are complete"
  const partial = await emptyResult(incomplete)
  expect(partial).toContain('Scan incomplete')
  expect(partial).not.toContain('No known vulnerability')
  const undeclared = await emptyResult(null)
  expect(undeclared).toContain('No known vulnerability')
  expect(undeclared).toContain(unknown)
  const full = await emptyResult(complete)
  expect(full).toContain('No known vulnerability')
  expect(full).not.toContain(unknown)
})

it('counts incomplete SBOMs in the repository list', async () => {
  await expect(repositoryList(incomplete)).resolves.toContain('1 incomplete SBOM')
  await expect(repositoryList(null)).resolves.not.toContain('incomplete')
})

it('tells complete, incomplete and unknown coverage apart in the inventory', async () => {
  const partial = await inventoryService(incomplete)
  expect(partial.startsWith('dbIncomplete')).toBe(true)
  expect(partial).toContain(
    'The SBOM has gaps: unsupported classifier postgres, unsupported ecosystem java-archive.',
  )
  await expect(inventoryService(complete)).resolves.toContain(
    'Complete. The cataloger reported no gaps.',
  )
  await expect(inventoryService(null)).resolves.toContain('Unknown. The SBOM does not say')
})
