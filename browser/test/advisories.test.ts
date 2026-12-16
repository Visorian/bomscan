import { test } from 'bun:test'
import assert from 'node:assert/strict'

import ranges from '../../server/fixtures/osv/ranges.json'
import { parseFindingsFeed } from '../../shared/findings-model.ts'
import { directFindings, UNAVAILABLE } from '../loader/advisories.ts'
import type { Match } from '../loader/scan.ts'

const repository = 'example/app'
const grpc: Match = {
  ecosystem: 'Go',
  name: 'google.golang.org/grpc',
  version: '1.74.2',
  purl: 'pkg:golang/google.golang.org/grpc@v1.74.2',
  advisories: ['GO-2026-6443', 'GHSA-2v4p-qf9q-27wj'],
  locations: [
    { kind: 'lockfile', path: 'api/go.mod', scope: 'runtime' },
    { kind: 'image', path: 'api', scope: null },
  ],
}

test('joins alias records for one version and reuses the downloads across package versions', async () => {
  const { signal } = new AbortController()
  let reads = 0
  const findings = await directFindings(
    repository,
    [grpc, { ...grpc, version: '1.74.3' }],
    signal,
    () => {},
    async (url, options) => {
      assert.equal(options.credentials, 'omit')
      assert.equal(options.signal, signal)
      const advisory = ranges.records.find(
        (entry) => url === `https://api.osv.dev/v1/vulns/${entry.id}`,
      )
      assert.ok(advisory)
      reads += 1
      return Response.json(advisory)
    },
  )
  assert.equal(reads, 2)
  const feed = parseFindingsFeed({
    selection: { owners: [], repositories: [repository] },
    repositories: [],
    findings,
  })
  assert.equal(feed.findings.length, 2)
  const [first, second] = feed.findings
  assert.ok(first)
  assert.notEqual(first.key, second?.key)
  assert.deepEqual(first.ids, grpc.advisories)
  assert.deepEqual(first.cves, ['CVE-2026-84445'])
  assert.deepEqual(first.locations, grpc.locations)
  assert.equal(first.purl, grpc.purl)
  assert.equal(first.severity, 'high')
  assert.equal(first.remediation.state, 'fix-published')
  assert.equal(first.remediation.steps[0]?.target, '1.82.2')
})

test('keeps ID-only matches with an explicit unknown fix when OSV details are missing or invalid', async () => {
  const findings = await directFindings(
    repository,
    [{ ...grpc, advisories: ['missing', 'mismatched'] }],
    new AbortController().signal,
    () => {},
    async (url) =>
      url.endsWith('missing')
        ? new Response(null, { status: 503 })
        : Response.json(ranges.records[0]),
  )
  assert.deepEqual(
    findings.map((entry) => entry.advisory),
    ['missing', 'mismatched'],
  )
  for (const finding of findings) {
    assert.equal(finding.summary, UNAVAILABLE)
    assert.equal(finding.severity, 'unknown')
    assert.equal(finding.remediation.state, 'unknown')
    assert.equal(finding.ranges, null)
    assert.deepEqual(finding.fixed, [])
  }
})

test('cancellation stops queued requests and rejects an unfinished scan', async () => {
  const controller = new AbortController()
  const reason = new Error('Stopped')
  const ids = Array.from({ length: 50 }, (_, index) => String(index))
  let requests = 0
  await assert.rejects(
    directFindings(
      repository,
      [{ ...grpc, advisories: ids }],
      controller.signal,
      () => {},
      async () => {
        requests += 1
        await Promise.resolve()
        controller.abort(reason)
        throw reason
      },
    ),
    reason,
  )
  assert.ok(requests > 0 && requests < ids.length)
})
