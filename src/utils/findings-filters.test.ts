import { expect, it } from 'vitest'

import type { FeedRepository } from '../../shared/findings-model.ts'
import { findingCounts, findingFacets, noPicks } from './findings-filters.ts'

it('distinguishes an unsuccessful first scan from a checked repository with no findings', () => {
  const clean: FeedRepository = {
    repository: 'sample/clean',
    artifactId: null,
    contract: null,
    importKind: null,
    imageError: null,
    imageState: 'none',
    images: [],
    ignores: [],
    matchedAt: 123,
    matchError: null,
    position: null,
    scannedAt: null,
    unresolved: 0,
    lockfiles: {
      checkedAt: 123,
      collected: true,
      complete: true,
      problem: null,
      treeProblem: null,
      lockfiles: [{ path: 'go.mod', state: 'read', problem: null, kept: false }],
    },
  }
  const failed = {
    ...clean,
    repository: 'sample/missing',
    matchedAt: null,
    lockfiles: {
      ...clean.lockfiles,
      collected: false,
      complete: false,
      lockfiles: [],
      problem: 'GitHub 404 reading /repos/sample/missing',
    },
  }
  const repositories = [failed, clean]
  expect(findingCounts([], repositories).repositories.map((entry) => entry.total)).toStrictEqual([
    null,
    0,
  ])
  expect(
    findingFacets([], repositories, noPicks).repositories.map((entry) => entry.count),
  ).toStrictEqual([null, 0])
})
