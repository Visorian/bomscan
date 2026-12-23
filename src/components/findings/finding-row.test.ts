import { expect, it } from 'vitest'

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

  const row: FindingRow = {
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
  expect(branchLabel(row)).toBe('Imported snapshot')
})
