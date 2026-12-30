import { expect, it } from 'vitest'

import { groupFindings } from '../../utils/finding-groups.ts'
import { investigationPrompt } from '../../utils/finding-prompt.ts'
import { findingFacets, noPicks } from '../../utils/findings-filters.ts'
import { branchLabel, repositoryDisplayName, repositoryLabel, wrapSegments } from './finding-row.ts'
import type { FindingRow } from './finding-row.ts'

it('splits package names, versions and advisory IDs after natural separators without dropping text', () => {
  expect(wrapSegments('@visorian/code-standards')).toStrictEqual([
    '@visorian/',
    'code-',
    'standards',
  ])
  expect(wrapSegments('@organizationname/longpackagenamepart')).toStrictEqual([
    '@organizationname/',
    'longpackagenamepart',
  ])
  expect(wrapSegments('GHSA-abcd-efgh-ijkl')).toStrictEqual(['GHSA-', 'abcd-', 'efgh-', 'ijkl'])
  expect(wrapSegments('12.34.56-beta.1')).toStrictEqual(['12.', '34.', '56-', 'beta.', '1'])
  expect(wrapSegments('org.apache.commons:commons_lang3')).toStrictEqual([
    'org.',
    'apache.',
    'commons:',
    'commons_',
    'lang3',
  ])
  expect(wrapSegments('singleunbrokensegment')).toStrictEqual(['singleunbrokensegment'])
  expect(wrapSegments('')).toStrictEqual([])
})

it('formats imported targets cleanly and reports Imported snapshot for their branch label', () => {
  expect(repositoryDisplayName('import:acme/platform')).toBe('acme/platform')
  expect(repositoryDisplayName('Visorian/bomscan')).toBe('Visorian/bomscan')
  expect(repositoryLabel('import:acme/platform')).toBe('acme/platform (imported)')
  expect(repositoryLabel('Visorian/bomscan')).toBe('Visorian/bomscan')

  expect(branchLabel(importedRow())).toBe('Imported snapshot')
})

function importedRow(): FindingRow {
  return {
    exposure: { note: 'Ships in api.', observation: 'observed', tier: 'image' },
    finding: {
      advisory: 'GO-2024-9999',
      branch: { paths: [], reason: 'No lockfile', state: 'unknown', versions: [] },
      cves: [],
      ecosystem: 'Go',
      fixed: ['1.22.5'],
      ids: ['GO-2024-9999'],
      ignored: null,
      key: 'import:acme/platform GO-2024-9999',
      locations: [{ kind: 'image', path: 'api', scope: null }],
      name: 'stdlib',
      purl: 'pkg:golang/stdlib@1.22.1',
      remediation: { state: 'image', steps: [], workflow: null },
      repository: 'import:acme/platform',
      severity: 'high',
      ranges: null,
      soleFix: '1.22.5',
      summary: 'Test',
      url: 'https://osv.dev/vulnerability/GO-2024-9999',
      version: '1.22.1',
    },
    fixedIn: { state: 'available', version: '1.22.5' },
    key: 'import:acme/platform GO-2024-9999',
    repository: {
      artifactId: null,
      contract: 'imported',
      importKind: 'local',
      ignores: [],
      imageError: null,
      imageState: 'read',
      images: [
        {
          components: 1,
          computed: false,
          source: 'file',
          reference: '/tmp/api.cdx.json',
          service: 'api',
          coverage: null,
          unmatched: 0,
        },
      ],
      lockfiles: {
        checkedAt: null,
        collected: false,
        complete: false,
        lockfiles: [],
        problem: null,
        treeProblem: null,
      },
      matchError: null,
      matchedAt: 1_700_000_000_000,
      position: null,
      repository: 'import:acme/platform',
      scannedAt: 1_700_000_000_000,
      unresolved: 0,
    },
  }
}

it('keeps a workspace dependency out of shipped results even when its archive has an image location', () => {
  const { finding, repository } = importedRow()
  if (!repository) {
    throw new Error('Missing fixture repository')
  }
  const workspace = {
    ...repository,
    repository: 'build:nuxt/nuxt/packages/nuxt',
    images: repository.images.map((item) => ({ ...item, source: 'Direct browser build' })),
    build: {
      request: { repository: 'nuxt/nuxt', directory: '', entry: '', ref: '' },
      sha: '1234567',
      workspace: 'packages/nuxt',
    },
  }
  const image = {
    ...repository,
    images: repository.images.map((item) => ({ ...item, source: 'bomscan Wasm' })),
  }
  const resolved = { ...finding, key: 'resolved', repository: workspace.repository }
  const declared = {
    ...finding,
    key: 'declared',
    name: 'other',
    locations: [{ kind: 'lockfile', path: 'go.mod', scope: 'runtime' }] as const,
  }
  const findings = [declared, resolved, finding]
  const repositories = [workspace, image]
  expect(groupFindings(findings, repositories).map((group) => group.tier)).toStrictEqual(
    expect.arrayContaining(['image', 'resolved', 'runtime']),
  )
  const selected = findingFacets(findings, repositories, {
    ...noPicks,
    category: 'Resolved',
  })
  expect(selected.findings).toStrictEqual([resolved])
  expect(selected.categories.map(({ label, count }) => [label, count])).toStrictEqual([
    ['Declared', 1],
    ['Resolved', 1],
    ['Shipped', 1],
  ])
  expect(
    findingFacets(findings, repositories, { ...noPicks, category: 'Declared' }).findings,
  ).toStrictEqual([declared])
  expect(
    findingFacets(findings, repositories, { ...noPicks, category: 'Shipped' }).findings,
  ).toStrictEqual([finding])
  expect(
    findingFacets(findings, repositories, { ...noPicks, scope: 'image' }).findings,
  ).toStrictEqual([finding])
  const prompt = investigationPrompt(selected.findings, repositories, {
    ...selected.picks,
    service: `${workspace.repository} api`,
  })
  expect(prompt).toContain('resolved')
  expect(prompt).not.toContain('ship in')
  expect(prompt).not.toContain('ships in')
  expect(groupFindings([finding], [repository])[0]?.tier).toBe('resolved')
})
