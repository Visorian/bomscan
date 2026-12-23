import { execFileSync } from 'node:child_process'
import { readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterAll, beforeAll, expect, it } from 'vitest'

import { findingsOf } from '../packages/matching/src/osv-findings.ts'
import type { Finding } from '../packages/matching/src/osv-findings.ts'
import { parseFindingsFeed } from '../shared/findings-model.ts'
import { array, fields, parse, string } from '../shared/json.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { matchFiles, provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'

/*
 * osv-scanner matches offline against OSV records as api.osv.dev serves them: `osv/ranges.json`
 * holds GO-2026-6443, its GHSA alias and a PyPI record with a GIT range; `osv/advisories.json`
 * adds an npm record with one range per release line and a Go record that ends at a last affected
 * version.
 */
const root = fileURLToPath(new URL('..', import.meta.url))
const fromAdvisories = new Set(['GHSA-23c5-xmqv-rm74', 'GHSA-685w-q87j-wqw3'])

let scanner: OsvScanner
let directory = ''

async function records(name: string): Promise<unknown[]> {
  const path = fileURLToPath(new URL(`fixtures/osv/${name}`, import.meta.url))
  return array(fields(parse(await readFile(path, 'utf8'))).get('records'))
}

beforeAll(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-ranges-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  const recorded = [
    ...(await records('ranges.json')),
    ...(await records('advisories.json')).filter((record) =>
      fromAdvisories.has(string(fields(record).get('id'))),
    ),
  ]
  const database = join(directory, 'osv')
  await writeAdvisoryDatabase(database, recorded, ['Go', 'npm', 'PyPI'])
  scanner = {
    ...(await provideOsvScanner(join(root, '.data', 'tools'))),
    advisoryDatabase: database,
  }
}, 300_000)

afterAll(async () => {
  await rm(directory, { force: true, recursive: true })
})

const goMod = `module example.com/app

go 1.24

require (
\tgithub.com/docker/distribution v2.8.3+incompatible
\tgoogle.golang.org/grpc v1.74.2
)
`
const packageLock = JSON.stringify({
  lockfileVersion: 3,
  name: 'app',
  packages: {
    '': { dependencies: { minimatch: '3.1.2' }, name: 'app' },
    'node_modules/minimatch': { version: '3.1.2' },
  },
  requires: true,
})

function span(...events: [string, string][]): { kind: string; version: string }[] {
  return events.map(([kind, version]) => ({ kind, version }))
}

it('keeps the SEMVER and ECOSYSTEM ranges of every advisory in a group, in record order, without GIT ranges', async () => {
  const output = await matchFiles(scanner, [
    { content: goMod, path: 'go.mod' },
    { content: packageLock, path: 'package-lock.json' },
    { content: 'requests==2.30.0\n', path: 'requirements.txt' },
  ])
  const findings = findingsOf(output, (path) => ({ kind: 'lockfile', path, scope: null }))
  const byName = new Map(findings.map((finding): [string, Finding] => [finding.name, finding]))

  // OSV's Go record keeps every release line in one range; its GHSA alias splits them.
  const grpc = byName.get('google.golang.org/grpc')
  expect(grpc?.ids).toStrictEqual(['GO-2026-6443', 'GHSA-2v4p-qf9q-27wj'])
  const lines = [
    [
      ['introduced', '0'],
      ['fixed', '1.82.2'],
    ],
    [
      ['introduced', '1.83.0'],
      ['fixed', '1.83.2'],
    ],
    [
      ['introduced', '1.84.0-dev'],
      ['fixed', '1.84.0-dev.0.20260825144003-d5a41119e0e3'],
    ],
    [
      ['introduced', '1.85.0-dev'],
      ['fixed', '1.85.0-dev.0.20260825072537-93e31b48545e'],
    ],
  ] satisfies [string, string][][]
  expect(grpc?.ranges).toStrictEqual([span(...lines.flat()), ...lines.map((line) => span(...line))])

  // One affected entry per release line, each with its own range.
  const minimatch = byName.get('minimatch')
  expect(minimatch?.ranges?.length).toBe(8)
  expect(minimatch?.ranges?.at(-1)).toStrictEqual(span(['introduced', '0'], ['fixed', '3.1.4']))

  expect(byName.get('github.com/docker/distribution')?.ranges).toStrictEqual([
    span(['introduced', '0'], ['last_affected', '2.8.3']),
  ])

  // The GIT range names commits; only the ECOSYSTEM range is kept.
  const requests = byName.get('requests')
  expect(requests?.fixed).toContain('2.31.0')
  expect(requests?.ranges).toStrictEqual([span(['introduced', '2.3.0'], ['fixed', '2.31.0'])])
}, 30_000)

/** A findings feed with one finding whose one range holds one event of this kind. */
function feed(kind: string): unknown {
  return {
    findings: [
      {
        advisory: 'GO-2026-6443',
        cves: [],
        ecosystem: 'Go',
        fixed: ['1.83.2'],
        ids: ['GO-2026-6443'],
        key: 'k',
        locations: [],
        name: 'google.golang.org/grpc',
        ranges: [[{ kind, version: '1.83.2' }]],
        remediation: { state: 'unknown', steps: [], workflow: null },
        repository: 'visorian/bomscan',
        severity: 'high',
        summary: '',
        url: '',
        version: 'v1.74.2',
      },
    ],
    repositories: [],
    selection: { owners: [], repositories: [] },
  }
}

it('refuses a feed whose ranges hold an event OSV does not define', () => {
  expect(parseFindingsFeed(feed('fixed')).findings[0]?.ranges).toStrictEqual([
    span(['fixed', '1.83.2']),
  ])
  expect(() => parseFindingsFeed(feed('patched'))).toThrow('Invalid range event.')
})
