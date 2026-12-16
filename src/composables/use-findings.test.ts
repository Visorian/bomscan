import { assert, expect, it, vi } from 'vitest'
import { effectScope } from 'vue'

import { localProblem, repositoryLimits, retryTime } from '../utils/github-limit.ts'
import { useFindings } from './use-findings.ts'

const repository = 'unjs/ofetch'
const reset = '2026-12-13T18:06:47.000Z'
const problem = `GitHub 403 rate limit reading /repos/${repository}; resets at ${reset}`
const failed = {
  repository,
  imageError: problem,
  lockfiles: {
    checkedAt: Date.parse(reset),
    collected: false,
    complete: false,
    lockfiles: [],
    problem,
    treeProblem: null,
  },
}

const status = (name: string) =>
  Response.json({
    scanner: { browser: true, version: '2.7.1' },
    recent: [],
    running: null,
    last: {
      repository: name,
      finishedAt: 1,
      unavailable: [],
      collected: [{ repository: name, images: null }],
    },
  })

it('keeps a saved 403 out of an unrelated refresh and reports it once on a failed retry', async () => {
  const target = 'drawdb-io/drawdb'
  const feed = () =>
    Response.json({
      selection: { owners: [], repositories: [], publicRepositories: [target, repository] },
      findings: [],
      repositories: [{ ...failed, imageState: 'none', images: [], ignores: [], unresolved: 0 }],
    })
  const request = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(feed())
    .mockResolvedValueOnce(status(target))
    .mockResolvedValueOnce(status(repository))
    .mockResolvedValueOnce(feed())
  const scope = effectScope()
  try {
    const findings = scope.run(() => useFindings(() => true))
    assert.isDefined(findings)
    await vi.waitFor(() => {
      expect(findings.refresh.value.finishedAt).toBe(1)
    })
    expect(findings.refresh.value.checked).toStrictEqual(new Set([target]))
    const limits = () =>
      repositoryLimits(findings.feed.value?.repositories ?? [], findings.refresh.value.checked)
    expect(limits().current.size).toBe(0)
    expect(limits().previous.get(repository)).toStrictEqual([problem])
    await findings.startRefresh(repository)
    expect(limits().current.get(repository)).toStrictEqual([problem])
    expect(limits().previous.size).toBe(0)
  } finally {
    request.mockRestore()
    scope.stop()
  }
})

it('shows a local reset time and stops recommending a wait once it has passed', () => {
  const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.parse(reset) - 1)
  try {
    const retry = retryTime([problem])
    expect(retry).toBeTruthy()
    expect(localProblem(problem)).toContain(`quota reset ${retry}`)
    expect(localProblem(problem)).not.toContain(reset)
    clock.mockReturnValue(Date.parse(reset))
    expect(retryTime([problem])).toBeNull()
  } finally {
    clock.mockRestore()
  }
})
