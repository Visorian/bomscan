import { expect, it } from 'vitest'

import type { AffectedRange, RangeEvent } from '../../packages/matching/src/osv-findings.ts'
import type { FeedFinding } from '../../shared/findings-model.ts'
import { groupFindings } from './finding-groups.ts'
import { promptFindings } from './finding-prompt.ts'
import { fixState } from './findings-filters.ts'
import { nextSort, sortGroups } from './findings-sort.ts'

const COMMIT_FIX = '0.58.1-0.20261009181718-2f1f834330b2'

function advisory(id: string, fix: string, version = 'v0.38.0'): FeedFinding {
  return {
    advisory: id,
    branch: null,
    cves: [],
    ecosystem: 'Go',
    fixed: [fix],
    ids: [id],
    ignored: null,
    key: `visorian/bomscan ${id} ${version}`,
    locations: [{ kind: 'lockfile', path: 'go.mod', scope: 'runtime' }],
    name: 'golang.org/x/crypto',
    purl: null,
    ranges: null,
    remediation: { state: 'fix-published', steps: [], workflow: null },
    repository: 'visorian/bomscan',
    severity: 'high',
    soleFix: fix,
    summary: '',
    url: `https://osv.dev/vulnerability/${id}`,
    version,
  }
}

// golang.org/x/crypto v0.38.0: one advisory is fixed only at a commit after the highest release.
const crypto = [
  advisory('GO-2025-0001', '0.43.0'),
  advisory('GO-2025-0002', '0.45.0'),
  advisory('GO-2026-0003', '0.52.0'),
  advisory('GO-2026-0004', '0.55.0'),
  advisory('GO-2026-0005', '0.56.0'),
  advisory('GO-2026-5932', COMMIT_FIX),
]

it('recommends the highest released fix and names the advisory only a commit fixes', () => {
  const [group] = groupFindings(crypto, [])
  expect(group?.fix).toStrictEqual({
    fixes: 5,
    total: 6,
    unknown: 0,
    unreleased: [{ advisory: 'GO-2026-5932', version: COMMIT_FIX }],
    upgrade: '0.56.0',
  })
  expect(promptFindings(crypto, [])).toContain(
    `0.56.0, the highest released fix, fixes 5 of 6; GO-2026-5932 has no released fix, only commit 2f1f834330b2 (pseudo-version ${COMMIT_FIX}).`,
  )
})

it('counts a commit fix that a later release includes as fixed by that release', () => {
  const findings = [advisory('GO-2026-5932', COMMIT_FIX), advisory('GO-2026-0006', '0.59.0')]
  const [group] = groupFindings(findings, [])
  expect(group?.fix).toMatchObject({ fixes: 2, unreleased: [], upgrade: '0.59.0' })
  expect(promptFindings(findings, [])).toContain('0.59.0 fixes all.')
})

it('recommends no upgrade when only a commit fixes the installed version', () => {
  const findings = [advisory('GO-2026-5932', COMMIT_FIX, '0.58.0')]
  const [group] = groupFindings(findings, [])
  expect(group?.fix).toMatchObject({ fixes: 0, upgrade: null })
  expect(promptFindings(findings, [])).toContain(
    `GO-2026-5932 has no released fix, only commit 2f1f834330b2 (pseudo-version ${COMMIT_FIX}).`,
  )
})

/** An OSV range from its events, such as `range('introduced', '0', 'fixed', '1.79.3')`. */
function range(...events: string[]): AffectedRange {
  const pairs: RangeEvent[] = []
  for (let index = 0; index < events.length; index += 2) {
    const kind = events[index]
    if (kind === 'introduced' || kind === 'fixed' || kind === 'last_affected' || kind === 'limit') {
      pairs.push({ kind, version: events[index + 1] ?? '' })
    }
  }
  return pairs
}

function ranged(
  id: string,
  fixed: string[],
  ranges: AffectedRange[] | null,
  version: string,
): FeedFinding {
  return {
    ...advisory(id, fixed[0] ?? '', version),
    fixed,
    name: 'google.golang.org/grpc',
    ranges,
    soleFix: null,
  }
}

// google.golang.org/grpc v1.74.2 in visorian/bomscan, with OSV's ranges of the Go record and its
// GHSA alias. GO-2026-6443 is fixed on each release line, so 1.83.1 still has it.
const lines = [
  range('introduced', '0', 'fixed', '1.82.2'),
  range('introduced', '1.83.0', 'fixed', '1.83.2'),
  range('introduced', '1.84.0-dev', 'fixed', '1.84.0-dev.0.20260825144003-d5a41119e0e3'),
  range('introduced', '1.85.0-dev', 'fixed', '1.85.0-dev.0.20260825072537-93e31b48545e'),
]
/** Its advisories, with their ranges or as stored before bomscan kept them. */
function grpcAdvisories(withRanges: boolean): FeedFinding[] {
  const kept = (ranges: AffectedRange[]): AffectedRange[] | null => (withRanges ? ranges : null)
  return [
    ...(
      [
        ['GO-2026-4762', '1.79.3'],
        ['GO-2026-6061', '1.82.1'],
        ['GO-2026-6348', '1.83.1'],
        ['GO-2026-6441', '1.83.1'],
      ] as const
    ).map(([id, fix]) => {
      const line = range('introduced', '0', 'fixed', fix)
      return ranged(id, [fix], kept([line, line]), 'v1.74.2')
    }),
    ranged(
      'GO-2026-6443',
      lines.map((line) => line.at(-1)?.version ?? ''),
      kept([lines.flat(), ...lines]),
      'v1.74.2',
    ),
  ]
}

it("moves the upgrade past a release an advisory's later range still holds", () => {
  const grpc = grpcAdvisories(true)
  const [group] = groupFindings(grpc, [])
  expect(group?.fix).toStrictEqual({
    fixes: 5,
    total: 5,
    unknown: 0,
    unreleased: [],
    upgrade: '1.83.2',
  })
  expect(promptFindings(grpc, [])).toContain('1.83.2 fixes all.')
  // Stored before bomscan kept ranges, the same advisories get the first fix of each.
  const [stored] = groupFindings(grpcAdvisories(false), [])
  expect(stored?.fix).toMatchObject({ fixes: 5, upgrade: '1.83.1' })
})

it('names no fix when an open range of the advisory holds every version it lists as fixed', () => {
  // GHSA-f3x9-2chm-73c8 for @nuxt/nitro-server: fixed in 4.6.4 on the 4.x line, while its 3.x
  // line is left open, which OSV reads as every later version.
  const finding: FeedFinding = {
    ...advisory('GHSA-f3x9-2chm-73c8', '4.6.4', '4.5.2'),
    ecosystem: 'npm',
    name: '@nuxt/nitro-server',
    ranges: [range('introduced', '4.2.0', 'fixed', '4.6.4'), range('introduced', '3.20.0')],
    soleFix: null,
  }
  expect(fixState(finding)).toBe('none')
  const [group] = groupFindings([finding], [])
  expect(group?.fix).toMatchObject({ fixes: 0, unreleased: [], upgrade: null })
  expect(promptFindings([finding], [])).toContain('1 advisory has no fixed version.')
})

it('sorts package versions by a key in both directions and returns to the default order', () => {
  const lodash = { ...advisory('GHSA-lodash', '4.17.21', '4.17.20'), name: 'lodash' }
  const findings = [...crypto, lodash]
  const defaultOrder = groupFindings(findings, []).map((group) => group.name)
  let sort = nextSort(null, 'advisories')
  expect(sortGroups(groupFindings(findings, []), sort).map((group) => group.name)).toStrictEqual([
    'lodash',
    'golang.org/x/crypto',
  ])
  sort = nextSort(sort, 'advisories')
  expect(sortGroups(groupFindings(findings, []), sort).map((group) => group.name)).toStrictEqual([
    'golang.org/x/crypto',
    'lodash',
  ])
  sort = nextSort(sort, 'advisories')
  expect(sort).toBeNull()
  expect(sortGroups(groupFindings(findings, []), sort).map((group) => group.name)).toStrictEqual(
    defaultOrder,
  )
})

it('sorts repositories by the names on screen regardless of scan mode', () => {
  const groups = groupFindings(
    [
      { ...advisory('A', '1.0.0'), repository: 'build:nuxt/nuxt/packages/nuxt' },
      { ...advisory('B', '1.0.0'), repository: 'example/storefront' },
    ],
    [],
  )
  const sort = nextSort({ key: 'package', desc: true }, 'repository')
  expect(sortGroups(groups, sort).map((group) => group.repository)).toStrictEqual([
    'example/storefront',
    'build:nuxt/nuxt/packages/nuxt',
  ])
})
