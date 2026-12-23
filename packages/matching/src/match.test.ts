import { expect, it } from 'vitest'

import { matchPackages } from './match.ts'
import { parseMitreCve } from './node-advisories.ts'
import { findingKey } from './osv-findings.ts'

const minimatch = { ecosystem: 'npm', name: 'minimatch', version: '10.2.5' }

function vulnerable(path: string) {
  return {
    packages: [
      {
        groups: [{ ids: ['GHSA-g3hv-75wg-m249'], max_severity: '7.5' }],
        package: minimatch,
        vulnerabilities: [{ id: 'GHSA-g3hv-75wg-m249', summary: 'ReDoS' }],
      },
    ],
    source: { path, type: 'lockfile' },
  }
}

function sbom(...purls: string[]) {
  return {
    bomFormat: 'CycloneDX',
    components: purls.map((purl) => ({ name: 'node', purl, type: 'application' })),
  }
}

const images = [
  { path: '/scan/a:b/web.cdx.json', sbom: sbom(), service: 'web' },
  { path: '/scan/worker.cdx.json', sbom: sbom('pkg:generic/node@26.15.0'), service: 'worker' },
]

it('joins one advisory of two services and a lockfile into a finding with every location', () => {
  const { findings, unmatched } = matchPackages({
    images,
    lockfiles: [
      {
        lockfile: 'app/bun.lock',
        packages: [
          { ...minimatch, scope: 'dev' },
          { ...minimatch, scope: 'runtime' },
        ],
        path: '/scan/app/bun.lock',
        peers: new Set(['minimatch@10.2.5']),
      },
    ],
    osv: {
      results: [
        vulnerable('/scan/app/bun.lock'),
        vulnerable('/scan/a:b/web.cdx.json'),
        // osv-scanner can append a package's occurrence to the path.
        vulnerable('/scan/worker.cdx.json:/usr/lib/node_modules/npm'),
        vulnerable('/scan/worker.cdx.json'),
        vulnerable('/scan/other.cdx.json'),
        vulnerable('/scan/app/bun.lock:1'),
      ],
    },
  })
  expect(findings).toHaveLength(1)
  expect(findings.map((finding) => findingKey(finding))).toStrictEqual([
    'GHSA-g3hv-75wg-m249 npm minimatch 10.2.5',
  ])
  expect(findings[0]?.locations).toStrictEqual([
    { kind: 'lockfile', path: 'app/bun.lock', peer: true, scope: 'runtime' },
    { kind: 'image', path: 'web', scope: null },
    { kind: 'image', path: 'worker', scope: null },
  ])
  expect(unmatched).toStrictEqual([])
})

function generic(name: string, version?: string) {
  return {
    package: { ecosystem: '', name, purl: `pkg:generic/${name}@${version ?? ''}`, version },
  }
}

it('reports image components without an ecosystem, and Node.js only without its advisories', () => {
  const advisory = parseMitreCve({
    containers: {
      cna: {
        affected: [
          {
            product: 'node',
            vendor: 'nodejs',
            versions: [{ lessThan: '26.15.1', status: 'affected', version: '26.0.0' }],
          },
        ],
      },
    },
    cveMetadata: { cveId: 'CVE-2026-143945', state: 'PUBLISHED' },
  })
  if (advisory === null) {
    throw new Error('Expected the CVE to parse.')
  }
  const osv = {
    results: [
      {
        packages: [generic('node', '26.15.0'), generic('bun', '1.4.5'), generic('blob')],
        source: { path: '/scan/worker.cdx.json:usr/local/bin' },
      },
    ],
  }
  const reason = 'OSV-Scanner gives it no ecosystem to match'
  const others = [
    { name: 'bun', reason, service: 'worker', version: '1.4.5' },
    { name: 'blob', reason, service: 'worker', version: null },
  ]

  const matched = matchPackages({ images, nodeAdvisories: [advisory], osv })
  expect(matched.findings.map((finding) => [findingKey(finding), finding.locations])).toStrictEqual(
    [['CVE-2026-143945 Node.js node 26.15.0', [{ kind: 'image', path: 'worker', scope: null }]]],
  )
  expect(matched.unmatched).toStrictEqual(others)

  expect(matchPackages({ images, osv })).toStrictEqual({
    findings: [],
    unmatched: [{ name: 'node', reason, service: 'worker', version: '26.15.0' }, ...others],
  })
})
