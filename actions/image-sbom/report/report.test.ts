import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { afterEach, describe, expect, it } from 'vitest'

import { array, fields, parse, string } from '../../../shared/json.ts'
import { parseAlert } from './alerts.ts'
import { ContractError } from './contract.ts'
import {
  alert,
  build,
  defaultEvidence,
  defaultInstalls,
  digestOf,
  net,
  npm,
  SERVICES,
} from './fixture.ts'
import type { Built, EvidenceSpec, FindingsDocument, Installed, Scenario } from './fixture.ts'
import type { Publisher, SarifState } from './github.ts'
import { runReport } from './run.ts'
import type { RunResult } from './run.ts'
import type { AlertsRead } from './select.ts'
import { escape } from './summary.ts'

const built: Built[] = []

afterEach(() => {
  for (const input of built.splice(0)) {
    rmSync(input.directory, { force: true, recursive: true })
  }
})

function prepare(options: Scenario = {}): Built {
  const result = build(options)
  built.push(result)
  return result
}

interface StubPublisher extends Publisher {
  readonly uploads: { commitSha: string; ref: string; sarif: string }[]
  readonly calls: string[]
}

/** A stand-in for GitHub's write side that records each upload and answers as configured. */
function stubPublisher(
  options: {
    readonly head?: string
    readonly defaultBranch?: string
    readonly reject?: boolean
    readonly states?: readonly SarifState['status'][]
  } = {},
): StubPublisher {
  const uploads: { commitSha: string; ref: string; sarif: string }[] = []
  const calls: string[] = []
  const states = [...(options.states ?? ['complete'])]
  return {
    branchHead: async (branch) => {
      calls.push(`head ${branch}`)
      return options.head ?? ''
    },
    calls,
    latestRun: async () => '8',
    repository: async () => {
      calls.push('default branch')
      return { defaultBranch: options.defaultBranch ?? 'main', fork: false }
    },
    sarifStatus: async () => {
      calls.push('status')
      const status = states.length > 1 ? (states.shift() ?? 'complete') : (states[0] ?? 'complete')
      return {
        errors: status === 'failed' ? ['locationFromSarifResult: expected artifact location'] : [],
        status,
      }
    },
    uploadSarif: async (upload) => {
      calls.push('upload')
      if (options.reject === true) {
        throw new Error('GitHub answered 403.')
      }
      uploads.push(upload)
      return 'sarif-1'
    },
    uploads,
  }
}

function alerts(...list: unknown[]): () => Promise<AlertsRead> {
  return async () => ({ alerts: list.map((entry) => parseAlert(entry)), ok: true })
}

interface Run extends RunResult {
  readonly summary: string
  readonly details: ReadonlyMap<string, unknown>
  readonly sarif: string | null
}

async function run(
  input: Built,
  options: {
    readonly mode?: 'preview' | 'complementary'
    readonly alerts?: () => Promise<AlertsRead>
    readonly publisher?: Publisher
    readonly env?: Record<string, string>
  } = {},
): Promise<Run> {
  const summary = join(input.directory, `summary-${String(Math.random()).slice(2)}.md`)
  const result = await runReport(
    {
      BOMSCAN_REPORT_POLL_ATTEMPTS: '3',
      BOMSCAN_REPORT_POLL_MS: '1',
      BUILD_SHA: input.sha,
      BUNDLE: input.bundle,
      GITHUB_EVENT_NAME: 'push',
      GITHUB_REF: 'refs/heads/main',
      GITHUB_REPOSITORY: 'example/app',
      GITHUB_RUN_ID: '8',
      GITHUB_SHA: input.sha,
      GITHUB_STEP_SUMMARY: summary,
      REPORT: options.mode ?? 'preview',
      REPORT_EVIDENCE: input.evidence,
      REPORT_FINDINGS: input.findings,
      REPORT_SERVICES: JSON.stringify(input.services),
      RUNNER_TEMP: input.directory,
      SOURCE_ROOT: input.root,
      ...options.env,
    },
    {
      alerts: options.alerts ?? alerts(),
      publisher: options.publisher ?? stubPublisher({ head: input.sha }),
    },
  )
  const sarifPath = result.outputs['report-path'] ?? ''
  return {
    ...result,
    details: fields(parse(readFileSync(result.outputs['report-details'] ?? '', 'utf8'))),
    sarif: sarifPath === '' ? null : readFileSync(sarifPath, 'utf8'),
    summary: readFileSync(summary, 'utf8'),
  }
}

interface SarifResult {
  readonly ruleId: string
  readonly uri: string
  readonly line: number
  readonly fingerprint: string
  readonly services: readonly string[]
}

function resultsOf(sarif: string | null): SarifResult[] {
  const [first] = array(fields(parse(sarif ?? '{"runs":[]}')).get('runs'))
  if (first === undefined) {
    return []
  }
  return array(fields(first).get('results')).map((value) => {
    const result = fields(value)
    const [location] = array(result.get('locations'))
    const physical = fields(fields(location).get('physicalLocation'))
    const properties = fields(result.get('properties'))
    return {
      fingerprint: string(fields(result.get('partialFingerprints')).get('primaryLocationLineHash')),
      line: Number(fields(physical.get('region')).get('startLine')),
      ruleId: string(result.get('ruleId')),
      services: array(properties.get('services')).map((service) => string(service)),
      uri: string(fields(physical.get('artifactLocation')).get('uri')),
    }
  })
}

function outcomes(details: ReadonlyMap<string, unknown>): string[] {
  return array(details.get('groups')).map((value) => {
    const group = fields(value)
    const location = group.get('location')
    const place =
      location === null
        ? 'none'
        : `${string(fields(location).get('path'))}:${String(fields(location).get('line'))}`
    return `${string(group.get('advisory'))} ${string(group.get('name'))} ${place} ${string(group.get('outcome'))}`
  })
}

interface Counted {
  readonly candidates: number
  readonly covered: number
  readonly dismissed: number
  readonly groups: number
  readonly notShipped: number
  readonly uncertain: number
}

function counts(details: ReadonlyMap<string, unknown>): Counted {
  const data = fields(details.get('counts'))
  return {
    candidates: Number(data.get('candidates')),
    covered: Number(data.get('covered')),
    dismissed: Number(data.get('dismissed')),
    groups: Number(data.get('groups')),
    notShipped: Number(data.get('notShipped')),
    uncertain: Number(data.get('uncertain')),
  }
}

const EXPECTED_RESULTS = [
  { line: 3, ruleId: 'DEBIAN-CVE-2026-10002', services: ['api'], uri: 'Dockerfile' },
  { line: 4, ruleId: 'GHSA-2222-3333-4444', services: ['api'], uri: 'services/api/package.json' },
  { line: 4, ruleId: 'GHSA-2222-3333-4444', services: ['web'], uri: 'services/web/package.json' },
  {
    line: 3,
    ruleId: 'GO-2026-1003',
    services: ['api', 'cron', 'jobs', 'mail', 'web'],
    uri: 'go.mod',
  },
]

const NOTHING_INSTALLED: Record<string, Installed[]> = Object.fromEntries(
  SERVICES.map((service) => [service, []]),
)

/** The default evidence with the entry for `name` changed. */
function evidenceWith(name: string, change: Partial<EvidenceSpec>): EvidenceSpec[] {
  const evidence = defaultEvidence()
  Object.assign(evidence.find((entry) => entry.name === name) ?? {}, change)
  return evidence
}

/** The fixture's findings document with its first image changed. */
function firstImage(
  change: (image: FindingsDocument['images'][number]) => FindingsDocument['images'][number],
) {
  return (document: FindingsDocument): FindingsDocument => ({
    ...document,
    images: document.images.map((image, index) => (index === 0 ? change(image) : image)),
  })
}

async function compared(...list: unknown[]): Promise<Run> {
  return await run(prepare(), { alerts: alerts(...list) })
}

async function reasonsOf(options: Scenario): Promise<string[]> {
  return (await run(prepare(options))).outputs['report-reasons']?.split(',') ?? []
}

/** `count` high findings in api, each with its own evidence. */
function highFindings(count: number): Scenario {
  return {
    evidence: Array.from({ length: count }, (_, index) => ({
      ecosystem: 'npm',
      line: 1,
      name: `pkg${String(index)}`,
      path: 'Dockerfile',
      services: ['api'],
      text: 'FROM',
    })),
    installs: {
      ...NOTHING_INSTALLED,
      api: Array.from({ length: count }, (_, index) =>
        npm(`pkg${String(index)}`, '1.0.0', [
          {
            aliases: [],
            fixed: '1.0.1',
            id: `GHSA-0000-0000-${String(index).padStart(4, '0')}`,
            score: '8.1',
            summary: 'high',
          },
        ]),
      ),
    },
  }
}

/** Runs one step after another, as successive workflow runs would. */
async function inTurn<Item, Result>(
  items: readonly Item[],
  step: (item: Item) => Promise<Result>,
): Promise<Result[]> {
  return await items.reduce<Promise<Result[]>>(
    async (previous, item) => [...(await previous), await step(item)],
    Promise.resolve([]),
  )
}

describe('preview', () => {
  it('selects high and critical shipped findings, one result per advisory, package and fix location', async () => {
    const input = prepare()
    const publisher = stubPublisher({ head: input.sha })
    const preview = await run(input, { publisher })

    expect(preview.exitCode).toBe(0)
    expect(preview.outputs['report-decision']).toBe('would-publish')
    expect(preview.outputs['report-complete']).toBe('true')
    // Five services built from one go.mod line give one result; lodash's two manifests give two.
    expect(
      resultsOf(preview.sarif).map(({ line, ruleId, services, uri }) => ({
        line,
        ruleId,
        services,
        uri,
      })),
    ).toStrictEqual(EXPECTED_RESULTS)
    // Medium, low, unrated and lockfile-only findings never become results.
    expect(counts(preview.details)).toStrictEqual({
      candidates: 4,
      covered: 0,
      dismissed: 0,
      groups: 4,
      notShipped: 1,
      uncertain: 0,
    })
    expect(fields(fields(preview.details.get('counts')).get('belowThreshold'))).toStrictEqual(
      new Map([
        ['low', 1],
        ['medium', 1],
        ['unknown', 1],
      ]),
    )
    // A preview writes nothing to GitHub, not even the reads publication makes.
    expect(publisher.calls).toStrictEqual([])
    expect(preview.summary).toContain('| Candidate results, limit 20 | 4 |')
    expect(preview.summary).toContain('1 medium, 1 low, 1 unknown')
  })

  it('keeps result identities when the inputs are reordered and the images rebuilt at other digests', async () => {
    const first = await run(prepare())
    const rebuilt = await run(
      prepare({ digest: (_service, index) => digestOf(index, 'b'), reversed: true }),
    )
    expect(resultsOf(rebuilt.sarif)).toStrictEqual(resultsOf(first.sarif))
    expect(rebuilt.sarif).toContain(`registry.example/api@${digestOf(0, 'b')}`)
    expect((await run(prepare({ reversed: true }))).sarif).toBe(first.sarif)
    const fingerprints = resultsOf(first.sarif).map((result) => result.fingerprint)
    expect(new Set(fingerprints).size).toBe(4)
    // A line that moves keeps its identity: the fingerprint hashes the evidence text, not the line.
    const moved = await run(
      prepare({
        evidence: evidenceWith('golang.org/x/net', { line: 4 }),
        files: {
          'go.mod':
            'module example.com/app\n\n// Pinned for the API.\nrequire golang.org/x/net v0.20.0\n',
        },
      }),
    )
    expect(resultsOf(moved.sarif).map((result) => result.fingerprint)).toStrictEqual(fingerprints)
  })

  it('distinguishes a successful empty comparison from one that could not complete', async () => {
    const empty = await run(prepare({ installs: NOTHING_INSTALLED }))
    expect(empty.outputs['report-decision']).toBe('would-publish')
    expect(empty.outputs['report-complete']).toBe('true')
    expect(resultsOf(empty.sarif)).toStrictEqual([])
    expect(empty.summary).toContain('finds no candidates')

    const unreadable = await run(prepare({ installs: NOTHING_INSTALLED }), {
      alerts: async () => ({
        ok: false,
        reason: { code: 'dependabot-rate-limited', message: 'rate-limited' },
      }),
    })
    expect(unreadable.outputs['report-decision']).toBe('withheld')
    expect(unreadable.outputs['report-complete']).toBe('false')
    expect(unreadable.outputs['report-reasons']).toBe('dependabot-rate-limited')
    expect(unreadable.sarif).toBeNull()
  })
})

describe('comparison with Dependabot', () => {
  it('leaves findings Dependabot reports, by GHSA or CVE alias, to Dependabot', async () => {
    const byGhsa = await compared(alert({ number: 1, state: 'open' }))
    expect(outcomes(byGhsa.details)).toContain(
      'GHSA-2222-3333-4444 lodash services/api/package.json:4 covered',
    )
    // The same advisory in web's manifest is a separate fix Dependabot does not report.
    expect(outcomes(byGhsa.details)).toContain(
      'GHSA-2222-3333-4444 lodash services/web/package.json:4 candidate',
    )
    expect(resultsOf(byGhsa.sarif)).toHaveLength(3)

    const byCve = await compared(alert({ ghsa: 'GHSA-9999-8888-7777', number: 2, state: 'open' }))
    expect(outcomes(byCve.details)).toContain(
      'GHSA-2222-3333-4444 lodash services/api/package.json:4 covered',
    )

    // Dependabot names web's lockfile, which the evidence links to web's manifest.
    const byLockfile = await compared(
      alert({ manifest: 'services/web/package-lock.json', number: 3, state: 'open' }),
    )
    expect(outcomes(byLockfile.details)).toContain(
      'GHSA-2222-3333-4444 lodash services/web/package.json:4 covered',
    )
  })

  it('respects dismissed and auto-dismissed alerts but not a fixed one', async () => {
    const dismissed = await compared(
      alert({ number: 1, state: 'dismissed' }),
      alert({ manifest: 'services/web/package.json', number: 2, state: 'auto_dismissed' }),
    )
    expect(counts(dismissed.details)).toMatchObject({ candidates: 2, dismissed: 2 })

    const recurred = await compared(alert({ number: 3, state: 'fixed' }))
    expect(outcomes(recurred.details)).toContain(
      'GHSA-2222-3333-4444 lodash services/api/package.json:4 candidate',
    )
    expect(recurred.summary).toContain('A fixed Dependabot alert does not cover this recurrence.')
  })

  it('never matches on a shared CVE alone or outside the alert range', async () => {
    const reports = await Promise.all([
      compared(alert({ name: 'lodash-es', number: 1, state: 'open' })),
      compared(alert({ number: 2, range: '>= 3.0.0, < 4.17.0', state: 'open' })),
    ])
    expect(reports.map((report) => counts(report.details))).toStrictEqual(
      reports.map(() => ({
        candidates: 4,
        covered: 0,
        dismissed: 0,
        groups: 4,
        notShipped: 1,
        uncertain: 0,
      })),
    )
  })

  it('withholds the report for an uncertain overlap and shows it in the summary only', async () => {
    const reports = await Promise.all([
      compared(alert({ number: 1, scope: 'development', state: 'auto_dismissed' })),
      compared(alert({ manifest: null, number: 2, state: 'open' })),
      compared(alert({ number: 3, range: '< 4.17.x', state: 'open' })),
    ])
    for (const report of reports) {
      expect(report.outputs['report-decision']).toBe('withheld')
      expect(report.outputs['report-complete']).toBe('false')
      expect(report.outputs['report-reasons']).toBe('uncertain-results')
      expect(report.sarif).toBeNull()
      expect(outcomes(report.details)).toContain(
        'GHSA-2222-3333-4444 lodash services/api/package.json:4 uncertain',
      )
    }
    expect(reports[0].summary).toContain('dismissed with development scope')
  })
})

describe('source evidence', () => {
  it('never takes a location from a service name alone', async () => {
    // Evidence for the service's other packages names nothing for openssl.
    const report = await run(
      prepare({ evidence: defaultEvidence().filter((entry) => entry.name !== 'openssl') }),
    )
    expect(outcomes(report.details)).toContain('DEBIAN-CVE-2026-10002 openssl none uncertain')
    expect(report.outputs['report-decision']).toBe('withheld')
  })

  it('encodes URI delimiters in a tracked file name without changing the source path', async () => {
    const path = 'build files/Dockerfile#1'
    const report = await run(
      prepare({
        evidence: evidenceWith('openssl', { path, line: 1 }),
        files: { [path]: 'RUN install openssl\n' },
      }),
    )
    expect(resultsOf(report.sarif).map((result) => result.uri)).toContain(
      'build%20files/Dockerfile%231',
    )
  })

  it('verifies each location against the file at the build commit', async () => {
    const [wrongLine, missingFile, twoPlaces] = await Promise.all([
      run(prepare({ evidence: evidenceWith('openssl', { line: 1 }) })),
      run(prepare({ evidence: evidenceWith('openssl', { path: 'Containerfile' }) })),
      run(
        prepare({
          evidence: [
            ...defaultEvidence(),
            {
              ecosystem: 'Debian',
              line: 1,
              name: 'openssl',
              path: 'Dockerfile',
              services: ['api'],
              text: 'FROM',
            },
          ],
        }),
      ),
    ])
    expect(wrongLine.summary).toContain('line 1 of Dockerfile does not contain the evidence text')
    expect(missingFile.summary).toContain('Containerfile does not exist at the build commit')
    expect(twoPlaces.summary).toContain('more than one source location accounts for this package')
    expect(
      [wrongLine, missingFile, twoPlaces].map((report) => report.outputs['report-reasons']),
    ).toStrictEqual(['uncertain-results', 'uncertain-results', 'uncertain-results'])
  })

  it('refuses evidence paths outside the repository and services outside the scope', async () => {
    await expect(
      run(
        prepare({
          evidence: [
            {
              ecosystem: 'npm',
              line: 1,
              name: 'lodash',
              path: '../secrets',
              services: ['api'],
              text: 'x',
            },
          ],
        }),
      ),
    ).rejects.toThrow(ContractError)
    await expect(
      run(prepare({ evidence: evidenceWith('lodash', { services: ['billing'] }) })),
    ).rejects.toThrow('report-services')
  })
})

/** Rewrites the bundle and each of its images. */
function rewriteBundle(
  input: Built,
  bundle: Record<string, unknown>,
  image: Record<string, unknown> = {},
): void {
  const document = Object.fromEntries(fields(parse(readFileSync(input.bundle, 'utf8'))))
  const images = array(document['images']).map((entry) =>
    Object.assign(Object.fromEntries(fields(entry)), image),
  )
  writeFileSync(input.bundle, JSON.stringify({ ...document, images, ...bundle }))
}

describe('image bundle', () => {
  it('reads a bundle with a generator, platform and verification like an earlier one', async () => {
    const input = prepare()
    const earlier = await run(input)
    const generator = { name: 'bomscan-image-sbom', version: '0.9.0' }
    rewriteBundle(
      input,
      { generator },
      {
        generator,
        platform: { architecture: 'amd64', os: 'linux' },
        verification: { signature: 'verified', transparencyLog: 'not-checked' },
      },
    )
    const current = await run(input)
    expect(earlier.outputs['report-complete']).toBe('true')
    expect(current.sarif).not.toBeNull()
    expect(current.sarif).toBe(earlier.sarif)
  })

  it('rejects a bundle without a build commit or with an image not pinned by digest', async () => {
    const unknownBuild = prepare()
    rewriteBundle(unknownBuild, { build: null })
    await expect(run(unknownBuild)).rejects.toThrow(ContractError)
    const tagged = prepare()
    rewriteBundle(tagged, {}, { reference: 'registry.example/api:latest' })
    await expect(run(tagged)).rejects.toThrow(ContractError)
  })
})

describe('coverage', () => {
  it('neither reports an incomplete image as clean nor closes its alerts', async () => {
    const publisher = stubPublisher()
    const clean = prepare({ installs: NOTHING_INSTALLED })
    rewriteBundle(
      clean,
      {},
      {
        coverage: {
          complete: false,
          gaps: [
            { classifier: 'postgres', code: 'unsupported-classifier' },
            { code: 'later-code', ecosystem: '<b>x</b>' },
          ],
        },
      },
    )
    const report = await run(clean, {
      mode: 'complementary',
      publisher: { ...publisher, branchHead: async () => clean.sha },
    })
    expect(report.outputs['report-decision']).toBe('withheld')
    expect(report.outputs['report-complete']).toBe('false')
    expect(report.outputs['report-reasons']).toBe('inventory-incomplete')
    expect(report.sarif).toBeNull()
    expect(publisher.uploads).toHaveLength(0)
    expect(report.summary).toContain('unsupported classifier postgres')
    expect(report.summary).toContain('later code &lt;b&gt;x')
    expect(report.summary).not.toContain('finds no candidates')
  })

  it('names images of unknown coverage and says nothing about complete ones', async () => {
    const input = prepare({ installs: NOTHING_INSTALLED })
    const unknown = await run(input)
    expect(unknown.outputs['report-decision']).toBe('would-publish')
    expect(unknown.details.get('unknownCoverage')).toStrictEqual([...SERVICES].toSorted())
    expect(unknown.summary).toContain('does not say whether the SBOM of these images is complete')

    rewriteBundle(input, {}, { coverage: { complete: true } })
    const complete = await run(input)
    expect(complete.details.get('unknownCoverage')).toStrictEqual([])
    expect(complete.summary).not.toContain('does not say whether')
  })
})

describe('completeness', () => {
  it('names each reason the inputs do not describe the declared scope at the build commit', async () => {
    const cases: [Record<string, string>, string][] = [
      [{ REPORT_SERVICES: JSON.stringify([...SERVICES, 'billing']) }, 'missing-services'],
      [{ REPORT_SERVICES: JSON.stringify(SERVICES.slice(1)) }, 'unexpected-services'],
      [{ BUILD_SHA: 'f'.repeat(40), GITHUB_SHA: 'f'.repeat(40) }, 'stale-bundle'],
    ]
    const reports = await Promise.all(
      cases.map(async ([env]) => await run(prepare({ evidence: null }), { env })),
    )
    expect(
      reports.map((report) =>
        report.outputs['report-reasons']
          ?.split(',')
          .includes(cases[reports.indexOf(report)]?.[1] ?? ''),
      ),
    ).toStrictEqual([true, true, true])
    for (const report of reports) {
      expect(report.outputs['report-complete']).toBe('false')
      expect(report.sarif).toBeNull()
    }
  })

  it('withholds stale, partial and failed scanner results and stale evidence', async () => {
    await expect(
      reasonsOf({ findings: (document) => ({ ...document, build: { sha: 'e'.repeat(40) } }) }),
    ).resolves.toContain('stale-findings')
    await expect(
      reasonsOf({ findings: firstImage((image) => ({ ...image, digest: digestOf(9, 'f') })) }),
    ).resolves.toContain('stale-findings')
    await expect(
      reasonsOf({ findings: (document) => ({ ...document, status: 'incomplete' }) }),
    ).resolves.toContain('findings-incomplete')
    await expect(
      reasonsOf({ findings: (document) => ({ ...document, images: document.images.slice(1) }) }),
    ).resolves.toContain('findings-incomplete')
    await expect(
      reasonsOf({
        findings: firstImage((image) => ({
          digest: image.digest,
          service: image.service,
          status: 'failed',
        })),
      }),
    ).resolves.toContain('matching-failed')
    await expect(reasonsOf({ evidenceSha: 'd'.repeat(40) })).resolves.toContain('stale-evidence')
  })

  it('rejects a truncated result before it can clear a snapshot', async () => {
    const input = prepare({
      findings: firstImage((image) => ({
        ...image,
        osv: { results: [{ source: { path: 'image.cdx.json' } }] },
      })),
    })
    const publisher = stubPublisher({ head: input.sha })
    await expect(run(input, { mode: 'complementary', publisher })).rejects.toThrow(ContractError)
    expect(publisher.uploads).toHaveLength(0)
  })

  it('withholds when the checkout lacks the build commit', async () => {
    const input = prepare()
    // The scenario's directory holds the inputs but is no checkout.
    const report = await run(input, { env: { SOURCE_ROOT: input.directory } })
    expect(report.outputs['report-reasons']).toContain('source-unavailable')
  })

  it('withholds a snapshot over the limit whole, and accepts one at the limit', async () => {
    const atLimit = await run(prepare(highFindings(20)))
    expect(atLimit.outputs['report-decision']).toBe('would-publish')
    expect(resultsOf(atLimit.sarif)).toHaveLength(20)

    const over = await run(prepare(highFindings(21)), { mode: 'complementary' })
    expect(over.outputs['report-decision']).toBe('withheld')
    expect(over.outputs['report-reasons']).toBe('over-limit')
    expect(over.sarif).toBeNull()
    expect(over.summary).toContain('21 results exceed the limit of 20')
  })
})

describe('complementary publication', () => {
  it('uploads exactly what preview selects, once, from a trusted run at the head of the default branch', async () => {
    const input = prepare()
    const preview = await run(input)
    const publisher = stubPublisher({ head: input.sha })
    const published = await run(input, { mode: 'complementary', publisher })
    expect(published.exitCode).toBe(0)
    expect(published.outputs['report-decision']).toBe('published')
    expect(published.outputs['sarif-id']).toBe('sarif-1')
    expect(publisher.uploads).toStrictEqual([
      { commitSha: input.sha, ref: 'refs/heads/main', sarif: preview.sarif },
    ])

    // A repeated run keeps the category, rules and fingerprints.
    const again = stubPublisher({ head: input.sha })
    await run(input, { mode: 'complementary', publisher: again })
    expect(again.uploads.map((upload) => upload.sarif)).toStrictEqual([preview.sarif])
    expect(preview.sarif).toContain('"id": "bomscan-images/images/"')
  })

  it('uploads nothing from pull requests, other branches, older commits or a moved branch', async () => {
    const cases: [Record<string, string>, string | null, string][] = [
      [
        { GITHUB_EVENT_NAME: 'pull_request', GITHUB_REF: 'refs/pull/1/merge' },
        null,
        'untrusted-event',
      ],
      [{ GITHUB_EVENT_NAME: 'pull_request_target' }, null, 'untrusted-event'],
      [{ GITHUB_REF: 'refs/heads/feature' }, null, 'not-default-branch'],
      [{ GITHUB_SHA: 'c'.repeat(40) }, null, 'build-not-current'],
      // A newer commit landed: an older, overlapping run must not replace its report.
      [{}, 'b'.repeat(40), 'build-not-current'],
    ]
    const decided = await Promise.all(
      cases.map(async ([env, head]) => {
        const input = prepare()
        const publisher = stubPublisher({ head: head ?? input.sha })
        const report = await run(input, { env, mode: 'complementary', publisher })
        return [
          report.outputs['report-decision'],
          report.outputs['report-reasons'],
          publisher.uploads.length,
        ]
      }),
    )
    expect(decided).toStrictEqual(cases.map((entry) => ['withheld', entry[2], 0]))
  })

  it('reports a rejected or failed upload as a failure, and an unprocessed one as unconfirmed', async () => {
    const input = prepare()
    const rejected = await run(input, {
      mode: 'complementary',
      publisher: stubPublisher({ head: input.sha, reject: true }),
    })
    expect(rejected.exitCode).toBe(1)
    expect(rejected.outputs['report-decision']).toBe('rejected')
    expect(rejected.summary).toContain('GitHub rejected the upload')

    const failed = await run(input, {
      mode: 'complementary',
      publisher: stubPublisher({ head: input.sha, states: ['pending', 'failed'] }),
    })
    expect(failed.exitCode).toBe(1)
    expect(failed.summary).toContain('locationFromSarifResult')

    const pending = await run(input, {
      mode: 'complementary',
      publisher: stubPublisher({ head: input.sha, states: ['pending'] }),
    })
    expect(pending.exitCode).toBe(0)
    expect(pending.outputs['report-decision']).toBe('processing')
    expect(pending.summary).toContain('does not confirm the publication')
  })

  it('drops a completed fix and a confirmed handoff from the next snapshot, and clears with an empty one', async () => {
    const publisher = stubPublisher()
    const fixed = defaultInstalls()
    fixed['web'] = [npm('lodash', '4.17.21', []), net]
    const runs: [Scenario, unknown[]][] = [
      [{}, []],
      // web updated lodash: its result leaves the snapshot.
      [{ installs: fixed }, []],
      // Dependabot now reports api's lodash: bomscan hands it over.
      [{ installs: fixed }, [alert({ number: 7, state: 'open' })]],
      // Nothing left: a complete empty report clears the category.
      [{ installs: NOTHING_INSTALLED }, []],
    ]
    const reports = await inTurn(runs, async ([options, list]) => {
      const input = prepare(options)
      return await run(input, {
        alerts: alerts(...list),
        mode: 'complementary',
        publisher: { ...publisher, branchHead: async () => input.sha },
      })
    })
    expect(reports.map((report) => report.outputs['report-decision'])).toStrictEqual(
      runs.map(() => 'published'),
    )
    expect(
      reports.map((report) => resultsOf(report.sarif).map((result) => result.uri)),
    ).toStrictEqual([
      ['Dockerfile', 'services/api/package.json', 'services/web/package.json', 'go.mod'],
      ['Dockerfile', 'services/api/package.json', 'go.mod'],
      ['Dockerfile', 'go.mod'],
      [],
    ])
    expect(publisher.uploads).toHaveLength(4)
  })

  it('never replaces an earlier report when a package loses its evidence or its match turns ambiguous', async () => {
    const publisher = stubPublisher()
    const runs: [Scenario, unknown[]][] = [
      [{}, []],
      [
        {
          evidence: defaultEvidence().filter((entry) => entry.path !== 'services/api/package.json'),
        },
        [],
      ],
      [{}, [alert({ manifest: null, number: 9, state: 'open' })]],
    ]
    const reports = await inTurn(runs, async ([options, list]) => {
      const input = prepare(options)
      return await run(input, {
        alerts: alerts(...list),
        mode: 'complementary',
        publisher: { ...publisher, branchHead: async () => input.sha },
      })
    })
    expect(reports.map((report) => report.outputs['report-decision'])).toStrictEqual([
      'published',
      'withheld',
      'withheld',
    ])
    // Other candidates remain, and still nothing is uploaded after the first report. An alert
    // without a manifest leaves both of lodash's fixes uncertain.
    expect(reports.map((report) => counts(report.details).candidates)).toStrictEqual([4, 3, 2])
    expect(publisher.uploads).toHaveLength(1)
  })
})

describe('summary', () => {
  it('escapes markup and links in values from inputs and advisories', () => {
    expect(escape('a|b <script>alert(1)</script> [x](https://evil.example) **bold**')).toBe(
      String.raw`a\|b &lt;script&gt;alert(1)&lt;/script&gt; \[x\](https:\/\/evil.example) \*\*bold\*\*`,
    )
    expect(escape('line\none\r\n::error::x')).toBe('line one ::error::x')
    expect(escape('x'.repeat(500))).toHaveLength(160)
  })

  it('stays bounded however many groups there are', async () => {
    const many = Array.from({ length: 600 }, (_, index) =>
      npm(`package-with-a-long-name-${String(index)}`, '1.0.0', [
        {
          aliases: [],
          fixed: '1.0.1',
          id: `GHSA-1111-1111-${String(index).padStart(4, '0')}`,
          score: '9.0',
          summary: 'x'.repeat(300),
        },
      ]),
    )
    const report = await run(prepare({ installs: { ...defaultInstalls(), api: many } }))
    expect(Buffer.byteLength(report.summary)).toBeLessThan(64 * 1024)
    expect(report.summary).toContain('more group(s) are not shown here')
    expect(counts(report.details).uncertain).toBe(600)
  })
})

describe('the worked example in docs/findings-report.md', () => {
  it('reconciles to the documented counts before and after a fix', async () => {
    const before = await run(prepare(), {
      alerts: alerts(
        alert({ number: 1, state: 'open' }),
        alert({ name: 'lodash-es', number: 2, state: 'open' }),
        alert({ manifest: 'services/web/package.json', number: 3, state: 'fixed' }),
      ),
    })
    expect(counts(before.details)).toStrictEqual({
      candidates: 3,
      covered: 1,
      dismissed: 0,
      groups: 4,
      notShipped: 1,
      uncertain: 0,
    })
    expect(before.summary).toContain('Compared with 3 Dependabot alert(s) of every state.')
    expect(
      resultsOf(before.sarif).map((result) => `${result.uri}:${String(result.line)}`),
    ).toStrictEqual(['Dockerfile:3', 'services/web/package.json:4', 'go.mod:3'])

    const fixed = defaultInstalls()
    fixed['web'] = [npm('lodash', '4.17.21', []), net]
    const after = await run(prepare({ installs: fixed }), {
      alerts: alerts(alert({ number: 1, state: 'open' })),
    })
    expect(counts(after.details)).toMatchObject({ candidates: 2, covered: 1, groups: 3 })
  })
})
