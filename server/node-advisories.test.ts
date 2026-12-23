import { expect, it } from 'vitest'

import { firstFix } from '../packages/matching/src/fixed-versions.ts'
import {
  compileNodeRange,
  extractNodeRuntimes,
  matchNodeRuntimes,
  parseMitreCve,
  parseOpenJsFeed,
  parseSecurityWgIndex,
} from '../packages/matching/src/node-advisories.ts'
import {
  createNodeAdvisoryCache,
  fetchNodeAdvisories,
  MITRE_CVE_BASE_URL,
  OPENJS_FEED_URL,
  SECURITY_WG_URL,
} from './node-advisories.ts'

const jsonParseCve = {
  containers: {
    cna: {
      affected: [
        {
          defaultStatus: 'unaffected',
          product: 'node',
          vendor: 'nodejs',
          versions: [
            {
              lessThan: '26.15.1',
              status: 'affected',
              version: '26.0.0',
              versionType: 'semver',
            },
          ],
        },
      ],
      descriptions: [
        {
          lang: 'en',
          value: 'A use-after-free in the V8 JSON parser lets malformed input corrupt memory.',
        },
      ],
      metrics: [
        {
          cvssV3_0: {
            baseScore: 9.8,
            baseSeverity: 'CRITICAL',
            version: '3.0',
          },
          format: 'CVSS',
        },
      ],
      title:
        'Node.js is vulnerable to remote code execution via memory corruption in JSON.parse() of malformed nested input',
    },
  },
  cveMetadata: {
    cveId: 'CVE-2026-143945',
    state: 'PUBLISHED',
  },
}

const securityWgSample = {
  '24': {
    cve: ['CVE-2016-1669'],
    description: 'V8 buffer overflow',
    patched: '^4.4.6 || ^5.12.0',
    severity: 'high',
    vulnerable: '>=6.0.0 <6.2.0 || 5.x || 4.x',
  },
  '54': {
    cve: ['CVE-2018-12115'],
    description: 'Out-of-bounds write in Buffer.write()',
    patched: '^6.14.4 || ^8.11.4 || >= 10.9.0',
    severity: 'medium',
    vulnerable: '<= 10',
  },
  '69': {
    cve: ['CVE-2020-8277'],
    description: 'DNS request amplification denial of service',
    patched: ' ^12.19.1 || ^14.15.1 || 15.2.1',
    severity: 'high',
    vulnerable: ' 12.x || 14.x || 15.x',
  },
  '9': {
    cve: [],
    overview: 'Historical unnumbered Node.js advisory\nSecond line omitted from summary',
    patched: '^6.9.0',
    severity: 'medium',
    vulnerable: '6.x',
  },
  '204': {
    cve: ['CVE-2026-21716'],
    description: 'Node.js Brotli decoder out-of-bounds write permits remote code execution',
    patched: '^22.23.4 || ^24.22.1 || ^26.12.1',
    severity: 'high',
    vulnerable: '22.x || 24.x || 26.x',
  },
}

it('parses security-wg ranges including wildcards, partial bounds, bare patched pins and unnumbered entries', () => {
  const { advisories, coveredCves } = parseSecurityWgIndex(securityWgSample)
  expect(coveredCves).toStrictEqual(
    new Set(['CVE-2016-1669', 'CVE-2018-12115', 'CVE-2020-8277', 'CVE-2026-21716']),
  )

  const brotli = advisories.find((entry) => entry.advisory === 'CVE-2026-21716')
  expect(brotli?.matches('26.12.0')).toBe(true)
  expect(brotli?.matches('26.12.1')).toBe(false)
  expect(brotli?.matches('24.22.0')).toBe(true)
  expect(brotli?.matches('24.22.1')).toBe(false)
  expect(brotli?.matches('25.1.0')).toBe(false)
  expect(brotli?.fixed).toStrictEqual(['22.23.4', '24.22.1', '26.12.1'])
  expect(
    firstFix({
      ecosystem: 'Node.js',
      fixed: brotli?.fixed ?? [],
      ranges: brotli?.ranges ?? null,
      soleFix: brotli?.soleFix ?? null,
      version: '24.22.0',
    }),
  ).toStrictEqual({ state: 'available', version: '24.22.1' })

  // `<= 10` covers 10.x up to `< 11.0.0-0`, patched by `>= 10.9.0`.
  const bufferWrite = advisories.find((entry) => entry.advisory === 'CVE-2018-12115')
  expect(bufferWrite?.matches('10.8.0')).toBe(true)
  expect(bufferWrite?.matches('10.9.0')).toBe(false)
  expect(bufferWrite?.matches('26.15.0')).toBe(false)

  // Bare patched version `15.2.1` covers newer 15.x releases too.
  const dns = advisories.find((entry) => entry.advisory === 'CVE-2020-8277')
  expect(dns?.matches('15.2.0')).toBe(true)
  expect(dns?.matches('15.2.1')).toBe(false)
  expect(dns?.matches('15.2.2')).toBe(false)

  // Compound `>=6.0.0 <6.2.0` records 6.2.0 as fixed alongside patched 4.x/5.x branches.
  const v8 = advisories.find((entry) => entry.advisory === 'CVE-2016-1669')
  expect(v8?.matches('6.1.0')).toBe(true)
  expect(v8?.matches('6.2.0')).toBe(false)
  expect(v8?.fixed).toStrictEqual(['4.4.6', '5.12.0', '6.2.0'])

  // Historical entries without a CVE link to security-wg and keep only the first line.
  const unnumbered = advisories.find((entry) => entry.advisory === 'NODEJS-CORE-9')
  expect(unnumbered).toMatchObject({
    advisory: 'NODEJS-CORE-9',
    cves: [],
    soleFix: '6.9.0',
    summary: 'Historical unnumbered Node.js advisory',
    url: 'https://github.com/nodejs/security-wg/blob/main/vuln/core/9.json',
  })
})

it('parses OpenJS CNA feed items for node only and parses MITRE CVE 5.1 records', () => {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel>
      <item><guid isPermaLink="false">CVE-2026-143945::node</guid></item>
      <item><guid isPermaLink="false">CVE-2026-999999::electron</guid></item>
      <item><guid isPermaLink="false"><![CDATA[CVE-2026-143945::node]]></guid></item>
    </channel></rss>`
  expect(parseOpenJsFeed(xml)).toStrictEqual(['CVE-2026-143945'])
  expect(() => parseOpenJsFeed('<html>error</html>')).toThrow('RSS')

  const parsed = parseMitreCve(jsonParseCve)
  expect(parsed).not.toBeNull()
  expect(parsed?.matches('26.15.0')).toBe(true)
  expect(parsed?.matches('26.15.1')).toBe(false)
  expect(parsed?.matches('24.22.3')).toBe(false)
  expect(parsed).toMatchObject({
    advisory: 'CVE-2026-143945',
    cves: ['CVE-2026-143945'],
    fixed: ['26.15.1'],
    ranges: [
      [
        { kind: 'introduced', version: '26.0.0' },
        { kind: 'fixed', version: '26.15.1' },
      ],
    ],
    severity: 'critical',
    soleFix: '26.15.1',
    url: 'https://www.cve.org/CVERecord?id=CVE-2026-143945',
  })

  expect(
    parseMitreCve({
      containers: { cna: { affected: [] } },
      cveMetadata: { cveId: 'CVE-2026-000001', state: 'REJECTED' },
    }),
  ).toBeNull()
})

it('fetches MITRE only for CVEs missing from security-wg and throws on any feed failure', async () => {
  const requested: string[] = []
  const rss = `<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel>
      <item><guid isPermaLink="false">CVE-2026-21716::node</guid></item>
      <item><guid isPermaLink="false">CVE-2026-143945::node</guid></item>
    </channel></rss>`

  const mockFetch = (async (input: string | URL | Request): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input)
    requested.push(url)
    if (url === SECURITY_WG_URL) {
      return Response.json({ '204': securityWgSample['204'] })
    }
    if (url === OPENJS_FEED_URL) {
      return new Response(rss, { status: 200 })
    }
    if (url === `${MITRE_CVE_BASE_URL}CVE-2026-143945`) {
      return Response.json(jsonParseCve)
    }
    return new Response('not found', { status: 404 })
  }) as typeof fetch

  const advisories = await fetchNodeAdvisories(mockFetch)
  expect(advisories.map((entry) => entry.advisory)).toStrictEqual([
    'CVE-2026-21716',
    'CVE-2026-143945',
  ])
  expect(requested).toStrictEqual([
    SECURITY_WG_URL,
    OPENJS_FEED_URL,
    `${MITRE_CVE_BASE_URL}CVE-2026-143945`,
  ])

  const failingMitre = (async (input: string | URL | Request): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input)
    if (url === SECURITY_WG_URL) {
      return Response.json({ '204': securityWgSample['204'] })
    }
    if (url === OPENJS_FEED_URL) {
      return new Response(rss, { status: 200 })
    }
    return new Response('upstream error', { status: 503 })
  }) as typeof fetch

  await expect(fetchNodeAdvisories(failingMitre)).rejects.toThrow('HTTP 503')
})

function nestedNodeSbom(purl: string, version: string): unknown {
  return {
    bomFormat: 'CycloneDX',
    components: [
      { name: 'bun', purl: 'pkg:generic/bun@1.4.5', type: 'application', version: '1.4.5' },
      {
        name: 'node',
        purl: 'pkg:generic/node@not-semver',
        type: 'application',
        version: 'not-semver',
      },
      {
        components: [{ name: 'node', purl, type: 'application', version }],
        name: 'container',
        type: 'container',
      },
    ],
  }
}

it('extracts nested Node.js runtime purls, skips non-SemVer or other generic binaries, and merges services', () => {
  const runtimes = extractNodeRuntimes([
    { sbom: nestedNodeSbom('pkg:generic/node@26.15.0', '26.15.0'), service: 'worker' },
    { sbom: nestedNodeSbom('pkg:generic/node@v26.15.0', 'v26.15.0'), service: 'api' },
  ])
  expect(runtimes).toStrictEqual([
    {
      purl: 'pkg:generic/node@26.15.0',
      rawVersion: '26.15.0',
      service: 'worker',
      version: '26.15.0',
    },
    {
      purl: 'pkg:generic/node@v26.15.0',
      rawVersion: 'v26.15.0',
      service: 'api',
      version: '26.15.0',
    },
  ])
  const parsed = parseMitreCve(jsonParseCve)
  const findings = matchNodeRuntimes(runtimes, parsed === null ? [] : [parsed])
  expect(findings).toHaveLength(1)
  expect(findings[0]).toMatchObject({
    advisory: 'CVE-2026-143945',
    ecosystem: 'Node.js',
    locations: [
      { kind: 'image', path: 'api', scope: null },
      { kind: 'image', path: 'worker', scope: null },
    ],
    name: 'node',
    severity: 'critical',
    soleFix: '26.15.1',
    version: '26.15.0',
  })
})

it('handles defaultStatus affected with unaffected exclusions and throws on ambiguous or unreadable CVE shapes', () => {
  const defaultAffected = parseMitreCve({
    containers: {
      cna: {
        affected: [
          {
            defaultStatus: 'affected',
            product: 'node',
            vendor: 'nodejs',
            versions: [{ lessThan: '*', status: 'unaffected', version: '26.15.1' }],
          },
        ],
        title: 'Affects all versions before 26.15.1',
      },
    },
    cveMetadata: { cveId: 'CVE-2026-100001', state: 'PUBLISHED' },
  })
  expect(defaultAffected?.matches('26.15.0')).toBe(true)
  expect(defaultAffected?.matches('26.15.1')).toBe(false)
  expect(defaultAffected?.ranges).toBeNull()
  expect(defaultAffected?.soleFix).toBeNull()

  const withWildcardLessThan = {
    containers: {
      cna: {
        affected: [
          {
            defaultStatus: 'unaffected',
            product: 'node',
            vendor: 'nodejs',
            versions: [{ lessThan: '26.*', status: 'affected', version: '26.0.0' }],
          },
        ],
      },
    },
    cveMetadata: { cveId: 'CVE-2026-100002', state: 'PUBLISHED' },
  }
  expect(() => parseMitreCve(withWildcardLessThan)).toThrow('unreadable Node.js version range')

  const withChanges = {
    containers: {
      cna: {
        affected: [
          {
            defaultStatus: 'unaffected',
            product: 'node',
            vendor: 'nodejs',
            versions: [
              {
                changes: [{ at: '26.15.1', status: 'unaffected' }],
                lessThan: '27.0.0',
                status: 'affected',
                version: '26.0.0',
              },
            ],
          },
        ],
      },
    },
    cveMetadata: { cveId: 'CVE-2026-100003', state: 'PUBLISHED' },
  }
  expect(() => parseMitreCve(withChanges)).toThrow('unreadable Node.js version range')

  const withBadUnaffected = {
    containers: {
      cna: {
        affected: [
          {
            defaultStatus: 'affected',
            product: 'node',
            vendor: 'nodejs',
            versions: [{ lessThan: '26.*', status: 'unaffected', version: '26.0.0' }],
          },
        ],
      },
    },
    cveMetadata: { cveId: 'CVE-2026-100004', state: 'PUBLISHED' },
  }
  expect(() => parseMitreCve(withBadUnaffected)).toThrow('unreadable Node.js unaffected range')

  const nonNodePublished = {
    containers: {
      cna: {
        affected: [
          {
            defaultStatus: 'unaffected',
            product: 'electron',
            vendor: 'openjs',
            versions: [{ lessThan: '30.0.0', status: 'affected', version: '29.0.0' }],
          },
        ],
      },
    },
    cveMetadata: { cveId: 'CVE-2026-100005', state: 'PUBLISHED' },
  }
  expect(() => parseMitreCve(nonNodePublished)).toThrow('no Node.js affected entry')

  expect(compileNodeRange('< 1.2.3-rc_1')).toBeNull()
  expect(compileNodeRange('< 1.2.3-')).toBeNull()
  expect(compileNodeRange('1.2-')).toBeNull()
  expect(compileNodeRange('1.2.3+a..b')).toBeNull()
  expect(compileNodeRange('< 1.2.3-rc..1')).toBeNull()
  expect(compileNodeRange('01.2.3')).toBeNull()
  expect(compileNodeRange('1.2.3.4')).toBeNull()
  expect(() => parseMitreCve(jsonParseCve, 'CVE-2026-999999')).toThrow(
    'returned CVE-2026-143945 for CVE-2026-999999',
  )
  expect(() =>
    parseSecurityWgIndex({
      '999': { cve: [], patched: '', severity: 'high', vulnerable: '< 1.2.3-rc_1' },
    }),
  ).toThrow('unreadable vulnerable range')
})

it('caches successes until TTL, backs off non-abort failures, deduplicates concurrent calls, and propagates aborts', async () => {
  let clock = 1000
  let calls = 0
  let failMessage: string | null = null

  const cached = createNodeAdvisoryCache({
    failureTtlMs: 60_000,
    load: async (signal) => {
      calls += 1
      signal?.throwIfAborted()
      if (failMessage !== null) {
        return await Promise.reject(new Error(failMessage))
      }
      return await Promise.resolve([])
    },
    now: () => clock,
    ttlMs: 3_600_000,
  })

  // Cache hit within TTL, refresh after TTL.
  await expect(cached()).resolves.toStrictEqual([])
  clock += 1000
  await expect(cached()).resolves.toStrictEqual([])
  expect(calls).toBe(1)

  clock += 3_600_000
  failMessage = 'upstream down'
  await expect(cached()).rejects.toThrow('upstream down')
  expect(calls).toBe(2)

  // Cached failure fails fast within backoff window, then retries after backoff expires.
  clock += 30_000
  await expect(cached()).rejects.toThrow('upstream down')
  expect(calls).toBe(2)

  clock += 30_001
  failMessage = null
  await expect(cached()).resolves.toStrictEqual([])
  expect(calls).toBe(3)

  // Sole caller abort cancels upstream and is NOT cached as a failure.
  clock += 3_600_000
  const signals: AbortSignal[] = []
  const abortCache = createNodeAdvisoryCache({
    failureTtlMs: 60_000,
    load: async (signal) => {
      if (signal !== undefined) {
        signals.push(signal)
      }
      return await new Promise<readonly []>((resolve, reject) => {
        signal?.addEventListener('abort', () => {
          reject(new Error('aborted upstream'))
        })
        if (signal === undefined) {
          resolve([])
        }
      })
    },
    now: () => clock,
    ttlMs: 3_600_000,
  })
  const controller = new AbortController()
  const pending = abortCache(controller.signal)
  controller.abort(new Error('caller cancelled'))
  await expect(pending).rejects.toThrow('caller cancelled')
  expect(signals[0]?.aborted).toBe(true)

  // Two concurrent callers share one fetch; aborting one does not cancel the other.
  let sharedCalls = 0
  const releasers: (() => void)[] = []
  const sharedGate = new Promise<boolean>((resolve) => {
    releasers.push(() => {
      resolve(true)
    })
  })
  const sharedCache = createNodeAdvisoryCache({
    load: async () => {
      sharedCalls += 1
      await sharedGate
      return []
    },
    now: () => clock,
  })
  const firstController = new AbortController()
  const first = sharedCache(firstController.signal)
  const second = sharedCache()
  firstController.abort(new Error('first cancelled'))
  await expect(first).rejects.toThrow('first cancelled')
  for (const release of releasers) {
    release()
  }
  await expect(second).resolves.toStrictEqual([])
  expect(sharedCalls).toBe(1)

  // A synchronous throw from load clears inFlight and retries cleanly after failure backoff.
  let syncCalls = 0
  const syncCache = createNodeAdvisoryCache({
    failureTtlMs: 60_000,
    // oxlint-disable-next-line typescript/promise-function-async -- Intentional synchronous throw before returning a promise.
    load: () => {
      syncCalls += 1
      if (syncCalls === 1) {
        throw new Error('sync boom')
      }
      return Promise.resolve([])
    },
    now: () => clock,
    ttlMs: 3_600_000,
  })
  await expect(syncCache()).rejects.toThrow('sync boom')
  clock += 60_001
  await expect(syncCache()).resolves.toStrictEqual([])
  expect(syncCalls).toBe(2)
})

it('caps feed response size, parses RSS with Unicode case-expansion and guid-less items linearly, and aborts sibling MITRE workers on error', async () => {
  const unicodeXml = `<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel>
      <item><title>İstanbul</title><guid>CVE-2026-143945::node</guid></item>
      <item><title>Second</title><guid>CVE-2026-143946::node</guid></item>
    </channel></rss>`
  expect(parseOpenJsFeed(unicodeXml)).toStrictEqual(['CVE-2026-143945', 'CVE-2026-143946'])

  const guidlessItems = `<rss><channel>${'<item><title>x</title></item>'.repeat(10_000)}<item><guid>CVE-2026-143945::node</guid></item></channel></rss>`
  expect(parseOpenJsFeed(guidlessItems)).toStrictEqual(['CVE-2026-143945'])

  const unclosed = `<rss><channel>${'<item><guid>CVE-2026-143945::node</guid>'.repeat(5000)}</channel></rss>`
  expect(parseOpenJsFeed(unclosed)).toStrictEqual([])

  const oversizedFetch = (async (input: string | URL | Request): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input)
    if (url === SECURITY_WG_URL) {
      return new Response('x'.repeat(200), { status: 200 })
    }
    return new Response('<rss><channel></channel></rss>', { status: 200 })
  }) as typeof fetch
  await expect(fetchNodeAdvisories(oversizedFetch, undefined, 100)).rejects.toThrow(
    'exceeds 100 bytes',
  )

  const rss = `<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel>
      <item><guid isPermaLink="false">CVE-2026-143945::node</guid></item>
      <item><guid isPermaLink="false">CVE-2026-143946::node</guid></item>
    </channel></rss>`
  let siblingAborted = false
  const abortingFetch = (async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input)
    if (url === SECURITY_WG_URL) {
      return Response.json({ '204': securityWgSample['204'] })
    }
    if (url === OPENJS_FEED_URL) {
      return new Response(rss, { status: 200 })
    }
    if (url.endsWith('CVE-2026-143945')) {
      return new Response('boom', { status: 503 })
    }
    return await new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => {
        siblingAborted = true
        reject(new Error('sibling aborted'))
      })
    })
  }) as typeof fetch
  await expect(fetchNodeAdvisories(abortingFetch)).rejects.toThrow('HTTP 503')
  expect(siblingAborted).toBe(true)
})
