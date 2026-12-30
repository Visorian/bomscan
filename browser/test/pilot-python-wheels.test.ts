import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { parse } from '../../shared/json.ts'
import { sha256 } from '../pilot/inputs.ts'
import { wheelInventory, wheelRank } from '../pilot/python-wheels.ts'
import { pythonPackages } from '../pilot/python.ts'
import { extractUncompressedTarEntries } from '../pilot/tar-manifests.ts'

const unchecked = /changed, huge, replaced, source-only/u
const text = new TextEncoder()
const FILES = 'https://files.pythonhosted.org/packages/'

test('ranks wheels in installer order for the selected Python on glibc', () => {
  const ordered = [
    'x-1-cp314-cp314-manylinux2014_x86_64.manylinux_2_28_x86_64.whl',
    'x-1-1-cp314-cp314-manylinux2014_x86_64.whl',
    'x-1-cp314-abi3-manylinux1_x86_64.whl',
    'x-1-cp39-abi3-manylinux_2_34_x86_64.whl',
    'x-1-py3-none-manylinux2014_x86_64.whl',
    'x-1-py314-none-any.whl',
    'x-1-py2.py3-none-any.whl',
    'x-1-py310-none-any.whl',
  ]
  const ranks = ordered.map((name) => wheelRank(name, '3.14.10'))
  assert.deepEqual(
    ranks,
    ranks.toSorted((a, b) => b - a),
  )
  assert.equal(new Set(ranks).size, ordered.length)
  assert.ok(ranks.every((rank) => rank > 0))
  for (const name of [
    'x-1-cp314-cp314t-manylinux2014_x86_64.whl',
    'x-1-cp314-cp314-musllinux_1_2_x86_64.whl',
    'x-1-cp314-cp314-manylinux2014_aarch64.whl',
    'x-1-cp313-cp313-manylinux2014_x86_64.whl',
    'x-1-cp315-abi3-manylinux2014_x86_64.whl',
    'x-1-py315-none-any.whl',
    'x-1-py2-none-any.whl',
    'x-1-cp314-cp314-win_amd64.whl',
    'x-1.tar.gz',
  ]) {
    assert.equal(wheelRank(name, '3.14'), 0, name)
  }
})

test('scans only wheels that match the lock and names the packages it could not check', async () => {
  const names = ['good', 'changed', 'source-only', 'replaced', 'huge']
  const digests = new Map(
    await Promise.all(names.map(async (name) => [name, await sha256(text.encode(name))] as const)),
  )
  const lock = {
    default: Object.fromEntries(
      names.map((name) => [
        name,
        { version: '==1.0', hashes: [`sha256:${String(digests.get(name))}`] },
      ]),
    ),
  }
  const requests: string[] = []
  let scanned: string[] = []
  const saved = globalThis.fetch
  try {
    globalThis.fetch = async (input, init) => {
      const url = input instanceof Request ? input.url : String(input)
      requests.push(url)
      assert.equal(init?.credentials, 'omit')
      assert.equal(init.redirect, 'error')
      const name = names.find((item) => url.includes(`/${item}`)) ?? ''
      if (url.startsWith(FILES)) {
        return new Response(name === 'changed' ? 'CHANGED' : name)
      }
      return Response.json({
        urls: [
          {
            packagetype: name === 'source-only' ? 'sdist' : 'bdist_wheel',
            filename: `${name}-1.0-py3-none-any.whl`,
            url: `${FILES}${name}-1.0-py3-none-any.whl`,
            size: name === 'huge' ? 1024 ** 3 : name.length,
            digests: { sha256: name === 'replaced' ? '0'.repeat(64) : digests.get(name) },
          },
        ],
      })
    }
    const { inventory, warnings } = await wheelInventory(
      pythonPackages('Pipfile.lock', lock),
      '3.14',
      'app',
      () => {},
      async (archive) => {
        scanned = [...extractUncompressedTarEntries(archive, { filter: () => true }).keys()]
        return text.encode(
          JSON.stringify({ sbom: { components: [] }, coverage: { complete: true } }),
        )
      },
    )
    assert.deepEqual(scanned, ['good-1.0-py3-none-any.whl'])
    for (const name of ['replaced', 'huge']) {
      assert.ok(!requests.includes(`${FILES}${name}-1.0-py3-none-any.whl`))
    }
    assert.equal(inventory?.kind, 'dependencies')
    assert.equal(warnings.length, 1)
    assert.match(warnings[0] ?? '', unchecked)
  } finally {
    globalThis.fetch = saved
  }
})

test('keeps the locked archives of each format', () => {
  const hash = 'a'.repeat(64)
  const url = `${FILES}demo-1-py3-none-any.whl`
  const file = { sha256: hash }
  const uv = pythonPackages('uv.lock', {
    package: [
      { name: 'app', source: { editable: '.' }, dependencies: [{ name: 'demo' }] },
      {
        name: 'demo',
        version: '1',
        source: { registry: 'https://pypi.org/simple' },
        wheels: [{ url, hash: `sha256:${hash}`, size: 3 }],
      },
    ],
  })
  assert.deepEqual(uv.files.get('demo@1'), [{ ...file, url, size: 3 }])
  const files = [{ file: 'demo-1-py3-none-any.whl', hash: `sha256:${hash}` }]
  for (const lock of [
    { package: [{ name: 'Demo', version: '1', files }] },
    { package: [{ name: 'Demo', version: '1' }], metadata: { files: { Demo: files } } },
  ]) {
    assert.deepEqual(pythonPackages('poetry.lock', lock).files.get('demo@1'), [file])
  }
  const pins = pythonPackages(
    'requirements.txt',
    `demo==1 --hash=sha256:${hash}\nother==2 --hash=sha512:${hash}\nplain==3`,
  )
  assert.deepEqual(parse(JSON.stringify([...pins.files])), [
    ['demo@1', [file]],
    ['other@2', []],
  ])
})

test('rejects mismatched versions and invalid sizes before downloading a locked wheel', async () => {
  const saved = globalThis.fetch
  const hash = 'a'.repeat(64)
  const requests: string[] = []
  const set = pythonPackages('uv.lock', {
    package: [
      { name: 'app', source: { editable: '.' }, dependencies: [{ name: 'demo' }] },
      {
        name: 'demo',
        version: '1',
        source: { registry: 'https://pypi.org/simple' },
        wheels: [
          { url: `${FILES}demo-2-py3-none-any.whl`, hash: `sha256:${hash}`, size: 3 },
          { url: `${FILES}demo-1-py3-none-any.whl`, hash: `sha256:${hash}`, size: -3 },
        ],
      },
    ],
  })
  try {
    globalThis.fetch = async (input) => {
      requests.push(input instanceof Request ? input.url : String(input))
      return new Response('foo')
    }
    const result = await wheelInventory(
      set,
      '3.14',
      'app',
      () => {},
      async () => text.encode(''),
    )
    assert.equal(result.inventory, undefined)
    assert.equal(result.warnings.length, 1)
    assert.deepEqual(requests, [])
  } finally {
    globalThis.fetch = saved
  }
})
