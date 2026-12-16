import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { array, fields, parse, string } from '../../shared/json.ts'
import { githubSbom } from '../loader/repository.ts'
import { inventory, matchPackages } from '../loader/scan.ts'
import type { ScanRequest } from '../loader/scan.ts'

const incomplete = /incomplete/u
const unsupported = /No supported/u
const unavailable = /503/u
const rateLimited = /public API limit/u
const invalid = /Invalid/u
const wrongFormat = /CycloneDX/u

const signal = new AbortController().signal
const ignore = (): void => {}
const base = 'https://api.github.com/repos/example/sample/git/'
const hash = 'a'.repeat(40)

test('a public scan pins nested lockfiles to the Git tree and includes dev, peer and replaced modules', async () => {
  const sources = [
    [
      'web/pnpm-lock.yaml',
      "lockfileVersion: '9.0'\nsnapshots:\n  'pkg@1.2.3(peer@4.0.0)': {}\n  'peer@4.0.0': {}",
    ],
    [
      'bun.lock',
      '{"packages":{"pkg":["pkg@1.2.3"], "other":["@org/other@2.0.0"], "ui":["ui@workspace:ui"],},}',
    ],
    [
      'service/package-lock.json',
      JSON.stringify({
        packages: {
          '': { name: 'skip' },
          'node_modules/dev': { version: '1.0.0', dev: true },
          'node_modules/dev/node_modules/peer': { version: '4.0.0', peer: true },
          'node_modules/alias': { name: 'original', version: '2.0.0' },
        },
      }),
    ],
    [
      'go.mod',
      'module example\nrequire (\n example.com/foo v1.2.3 // indirect\n example.com/local v1.2.3\n)\nreplace (\n example.com/foo v1.2.3 => example.com/fork v1.0.1\n example.com/local => ../local\n)',
    ],
    ['vendor/yarn.lock', ''],
    ['README.md', ''],
  ] as const
  const files = sources.map(([path, text], index) => ({
    path,
    size: text.length,
    type: 'blob',
    sha: String(index).repeat(40),
  }))
  let calls = 0
  const request: ScanRequest = async (url, options) => {
    assert.equal(options.credentials, 'omit')
    assert.equal(options.signal, signal)
    calls += 1
    if (url === `${base}trees/HEAD?recursive=1`) {
      return Response.json({ truncated: false, tree: files })
    }
    const index = files.findIndex(({ sha }) => url === `${base}blobs/${sha}`)
    assert.ok(index !== -1 && index < 4)
    assert.equal(new Headers(options.headers).get('accept'), 'application/vnd.github.raw+json')
    return new Response(sources[index]?.[1])
  }
  const input = await githubSbom('https://github.com/Example/Sample.git', signal, ignore, request)
  assert.equal(calls, 5)
  assert.ok(input.excluded.includes('yarn.lock'))
  assert.ok(input.excluded.includes('1 dependency'))
  assert.deepEqual(
    inventory(input.document)
      .packages.map((pkg) => `${pkg.name}@${pkg.version}`)
      .toSorted(),
    [
      '@org/other@2.0.0',
      'dev@1.0.0',
      'example.com/fork@1.0.1',
      'original@2.0.0',
      'peer@4.0.0',
      'pkg@1.2.3',
    ],
  )
})

test('incomplete trees, failed blobs and public API limits never produce a clean report', async () => {
  const scan = async (request: ScanRequest) =>
    await githubSbom('example/sample', signal, ignore, request)
  await assert.rejects(
    scan(async () => Response.json({ truncated: true, tree: [] })),
    incomplete,
  )
  await assert.rejects(
    scan(async () => Response.json({ truncated: false, tree: [] })),
    unsupported,
  )
  await assert.rejects(
    scan(async (url) =>
      url.includes('trees/')
        ? Response.json({
            truncated: false,
            tree: [{ path: 'go.mod', size: 10, sha: hash, type: 'blob' }],
          })
        : new Response(null, { status: 503 }),
    ),
    unavailable,
  )
  await assert.rejects(
    scan(
      async () => new Response(null, { status: 403, headers: { 'x-ratelimit-remaining': '0' } }),
    ),
    rateLimited,
  )
  await assert.rejects(
    githubSbom('https://example.net/example/sample', signal, ignore, async () =>
      assert.fail('unexpected fetch'),
    ),
    invalid,
  )
})

test('normalizes OSV coordinates across nested CycloneDX and SPDX without forwarding file metadata', async () => {
  const purl = 'pkg:npm/%40org/lib@1.0.0?download_url=https://private.example/package'
  const inventoryFile = {
    schema: 'bomscan.sboms/v1',
    images: [
      {
        sbom: {
          bomFormat: 'CycloneDX',
          components: [
            { purl, components: [{ purl: 'pkg:golang/stdlib@go1.25.0' }] },
            {
              name: 'libfoo',
              version: '1.0',
              purl: 'pkg:deb/debian/libfoo@1.0?distro=debian-13.2&upstream=foo%401.0~deb13',
            },
            { purl: 'pkg:apk/alpine/busybox@1.0-r0?distro=alpine-3.23.1' },
            { purl: 'pkg:npm/no-version' },
            { purl: 'pkg:npm/unknown@%5E1.0.0' },
            { purl: 'pkg:cocoapods/tool@1.0.0' },
          ],
        },
      },
      {
        sbom: {
          spdxVersion: 'SPDX-2.3',
          packages: [{ externalRefs: [{ referenceType: 'purl', referenceLocator: purl }] }],
        },
      },
    ],
  }
  const info = inventory(inventoryFile)
  assert.equal(info.skipped, 3)
  assert.equal(info.packages.length, 4)
  const results = await matchPackages(info.packages, signal, ignore, async (url, init) => {
    assert.equal(url, 'https://api.osv.dev/v1/querybatch')
    assert.equal(init.credentials, 'omit')
    assert.equal(init.signal, signal)
    assert.deepEqual(parse(string(init.body)), {
      queries: [
        { package: { ecosystem: 'npm', name: '@org/lib' }, version: '1.0.0' },
        { package: { ecosystem: 'Go', name: 'stdlib' }, version: '1.25.0' },
        { package: { ecosystem: 'Debian:13', name: 'foo' }, version: '1.0~deb13' },
        { package: { ecosystem: 'Alpine:v3.23', name: 'busybox' }, version: '1.0-r0' },
      ],
    })
    return Response.json({ results: [{}, {}, { vulns: [{ id: 'one' }] }, {}] })
  })
  assert.equal(results[0]?.name, 'foo')
  assert.throws(() => inventory({}), wrongFormat)
})

test('counts completed package versions once across batches and OSV continuation pages', async () => {
  const packages = Array.from({ length: 301 }, (_, index) => ({
    name: `pkg${String(index)}`,
    version: '1.2.3',
    ecosystem: 'npm',
  }))
  const progress: number[] = []
  const results = await matchPackages(
    packages,
    signal,
    (count) => {
      progress.push(count)
    },
    async (_, init) => {
      const queries = array(fields(parse(string(init.body))).get('queries'))
      if (queries.length === 300) {
        return Response.json({
          results: queries.map((__, index) =>
            index === 0 ? { next_page_token: 'next', vulns: [{ id: 'first' }] } : {},
          ),
        })
      }
      assert.equal(queries.length, 1)
      if (fields(queries[0]).get('page_token') === 'next') {
        return Response.json({ results: [{ vulns: [{ id: 'second' }] }] })
      }
      return Response.json({ results: [{}] })
    },
  )
  assert.deepEqual(progress, [299, 300, 301])
  assert.equal(results.length, 301)
  assert.deepEqual(results[0]?.advisories, ['first', 'second'])
  await assert.rejects(
    matchPackages(packages, signal, ignore, async () => Response.json({ results: [] })),
    incomplete,
  )
})
