import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import { normalizeSbomForOsv } from './osv-sbom.ts'

const root = fileURLToPath(new URL('../../..', import.meta.url))
const jqFilter = join(root, 'actions/image-sbom/osv-sbom.jq')

describe('normalizeSbomForOsv', () => {
  it('matches actions/image-sbom/osv-sbom.jq across Debian, Ubuntu, Go stdlib, nested components, and edge qualifiers', () => {
    const raw = {
      bomFormat: 'CycloneDX',
      components: [
        {
          name: 'libssl3t64',
          purl: 'pkg:deb/debian/libssl3t64@3.5.1-1%2Bdeb13u1?arch=amd64&distro=debian-13.2&upstream=openssl',
          type: 'library',
          version: '3.5.1-1+deb13u1',
        },
        {
          name: 'libfoo1',
          purl: 'pkg:deb/debian/libfoo1@1%3A2.0-1%2Bb1?arch=amd64&distro=debian-13.2.1&upstream=foo%401%3A2.0-1%2Bdeb13u1#subpath',
          type: 'library',
          version: '1:2.0-1+b1',
        },
        {
          name: 'openssl',
          purl: 'pkg:deb/debian/openssl@3.5.1-1?arch=amd64&distro=debian-12.10',
          type: 'library',
          version: '3.5.1-1',
        },
        {
          name: 'other',
          purl: 'pkg:deb/debian/other@1.0-1?upstream=debian-13.2&distro=debian-12.10',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'query-boundary',
          purl: 'pkg:deb/debian/query-boundary@1.0-1?tag=x?upstream=wrong&upstream=right&distro=debian-13.2',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'frag-only',
          purl: 'pkg:deb/debian/frag-only@1.0-1#?upstream=ignored&distro=debian-13.2',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'bad-escape',
          purl: 'pkg:deb/debian/bad-escape@1.0-1?distro=debian-13.2&upstream=src%ZZ%401.0-1',
          type: 'library',
          version: '1.0-1+b1',
        },
        {
          name: 'bad-utf8',
          purl: 'pkg:deb/debian/bad-utf8@1.0-1?distro=debian-13.2&upstream=src%FF%401',
          type: 'library',
          version: '1.0-1+b1',
        },
        {
          name: 'libbar1',
          purl: 'pkg:deb/ubuntu/libbar1@2.0-1ubuntu1?arch=amd64&distro=ubuntu-24.04&upstream=bar',
          type: 'library',
          version: '2.0-1ubuntu1',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.27.3',
          type: 'library',
          version: 'go1.27.3',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@go1.25.4?type=binary',
          type: 'library',
          version: 'go1.25.4',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@go1.25.4',
          type: 'library',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.27.3',
          type: 'library',
          version: 'go',
        },
        {
          name: 'empty-upstream-parts',
          purl: 'pkg:deb/debian/empty-upstream-parts@1.0-1?distro=debian-13.2&upstream=%40',
          type: 'library',
          version: '1.0-1',
        },
        {
          components: [
            {
              name: 'stdlib',
              purl: 'pkg:golang/stdlib@go1.27.3',
              type: 'library',
              version: 'go1.27.3',
            },
            {
              components: [
                {
                  name: 'libdeep1',
                  purl: 'pkg:deb/debian/libdeep1@1.0-1?distro=debian-13.2&upstream=deep%401.0-0',
                  type: 'library',
                  version: '1.0-1',
                },
              ],
              name: 'middle',
              purl: 'pkg:npm/middle@1.0.0',
              type: 'library',
              version: '1.0.0',
            },
          ],
          name: 'parent',
          purl: 'pkg:npm/parent@1.0.0',
          type: 'library',
          version: '1.0.0',
        },
      ],
      specVersion: '1.6',
      version: 1,
    }
    const snapshot = structuredClone(raw)

    const normalized = normalizeSbomForOsv(raw)
    expect(raw).toStrictEqual(snapshot)

    const fromJq: unknown = JSON.parse(
      execFileSync('jq', ['-f', jqFilter], {
        encoding: 'utf8',
        input: JSON.stringify(raw),
      }),
    )
    const expected = {
      bomFormat: 'CycloneDX',
      components: [
        {
          name: 'openssl',
          purl: 'pkg:deb/debian/libssl3t64@3.5.1-1%2Bdeb13u1?arch=amd64&distro=debian-13&upstream=openssl',
          type: 'library',
          version: '3.5.1-1+deb13u1',
        },
        {
          name: 'foo',
          purl: 'pkg:deb/debian/libfoo1@1%3A2.0-1%2Bb1?arch=amd64&distro=debian-13&upstream=foo%401%3A2.0-1%2Bdeb13u1#subpath',
          type: 'library',
          version: '1:2.0-1+deb13u1',
        },
        {
          name: 'openssl',
          purl: 'pkg:deb/debian/openssl@3.5.1-1?arch=amd64&distro=debian-12',
          type: 'library',
          version: '3.5.1-1',
        },
        {
          name: 'debian-13.2',
          purl: 'pkg:deb/debian/other@1.0-1?upstream=debian-13.2&distro=debian-12',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'right',
          purl: 'pkg:deb/debian/query-boundary@1.0-1?tag=x?upstream=wrong&upstream=right&distro=debian-13',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'frag-only',
          purl: 'pkg:deb/debian/frag-only@1.0-1#?upstream=ignored&distro=debian-13.2',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'src%ZZ',
          purl: 'pkg:deb/debian/bad-escape@1.0-1?distro=debian-13&upstream=src%ZZ%401.0-1',
          type: 'library',
          version: '1.0-1',
        },
        {
          name: 'src%FF',
          purl: 'pkg:deb/debian/bad-utf8@1.0-1?distro=debian-13&upstream=src%FF%401',
          type: 'library',
          version: '1',
        },
        {
          name: 'bar',
          purl: 'pkg:deb/ubuntu/libbar1@2.0-1ubuntu1?arch=amd64&distro=ubuntu-24.04&upstream=bar',
          type: 'library',
          version: '2.0-1ubuntu1',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.27.3',
          type: 'library',
          version: '1.27.3',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.25.4?type=binary',
          type: 'library',
          version: '1.25.4',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.25.4',
          type: 'library',
        },
        {
          name: 'stdlib',
          purl: 'pkg:golang/stdlib@1.27.3',
          type: 'library',
          version: 'go',
        },
        {
          name: 'empty-upstream-parts',
          purl: 'pkg:deb/debian/empty-upstream-parts@1.0-1?distro=debian-13&upstream=%40',
          type: 'library',
          version: '1.0-1',
        },
        {
          components: [
            {
              name: 'stdlib',
              purl: 'pkg:golang/stdlib@1.27.3',
              type: 'library',
              version: '1.27.3',
            },
            {
              components: [
                {
                  name: 'deep',
                  purl: 'pkg:deb/debian/libdeep1@1.0-1?distro=debian-13&upstream=deep%401.0-0',
                  type: 'library',
                  version: '1.0-0',
                },
              ],
              name: 'middle',
              purl: 'pkg:npm/middle@1.0.0',
              type: 'library',
              version: '1.0.0',
            },
          ],
          name: 'parent',
          purl: 'pkg:npm/parent@1.0.0',
          type: 'library',
          version: '1.0.0',
        },
      ],
      specVersion: '1.6',
      version: 1,
    }
    expect(normalized).toStrictEqual(expected)
    expect(fromJq).toStrictEqual(expected)
    // Idempotent: normalizing an already-normalized SBOM returns the exact same reference.
    expect(normalizeSbomForOsv(normalized)).toBe(normalized)
  })

  it('handles non-CycloneDX inputs, missing or null components, and non-object entries safely with jq parity', () => {
    const cases: readonly unknown[] = [
      null,
      'not-an-object',
      { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1 },
      { bomFormat: 'CycloneDX', components: null, specVersion: '1.6', version: 1 },
      {
        bomFormat: 'CycloneDX',
        components: [null, { name: 'bad-purl', purl: 123, version: 'go1.0.0' }],
      },
    ]
    for (const input of cases) {
      const normalized = normalizeSbomForOsv(input)
      expect(normalized).toBe(input)
      const fromJq: unknown = JSON.parse(
        execFileSync('jq', ['-f', jqFilter], {
          encoding: 'utf8',
          input: JSON.stringify(input),
        }),
      )
      expect(normalized).toStrictEqual(fromJq)
    }
  })
})
