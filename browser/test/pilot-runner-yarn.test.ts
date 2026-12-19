import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { fields, parse } from '../../shared/json.ts'
import { registryPin } from '../pilot/javascript-npm.ts'
import type { PackagePin } from '../pilot/javascript-npm.ts'
import {
  hydrateInstalledYarnManifests,
  sanitizeYarnManifest,
  yarnManifestHandler,
  yarnPreloadScript,
} from '../pilot/runner-yarn.ts'
import { joinRunner } from '../pilot/runner.ts'
import { staticAlpineFiles } from '../pilot/static-alpine.ts'
import {
  extractTarPackageJsons,
  extractUncompressedTarEntries,
  packGzipTar,
  packTar,
} from '../pilot/tar-manifests.ts'
import { targetFor } from '../pilot/target.ts'

const encoder = new TextEncoder()
const decoder = new TextDecoder()
const hashA = `sha512-${'A'.repeat(86)}==`
const hashB = `sha512-${'B'.repeat(86)}==`
const pinA = registryPin('fast-uri', '3.1.0', hashA)
const pinB = registryPin('@scope/pkg', '1.2.3', hashB)

const integrityMismatch = /integrity mismatch/u
const manifestMismatch = /manifest mismatch/u
const notInLock = /is not in yarn\.lock/u
const invalidApk = /Invalid static Alpine APK packages/u

test('sanitizes registry manifests, verifies sha512 integrity, and omits bin/scripts for Phase 1', () => {
  const { json, verifiedIntegrity } = sanitizeYarnManifest(
    {
      name: 'fast-uri',
      version: '3.1.0',
      dependencies: { a: '^1.0.0' },
      peerDependencies: { vite: '^8.0.0' },
      os: ['linux'],
      cpu: ['x64'],
      bin: { cli: 'bin/cli.js' },
      scripts: { postinstall: 'echo nope' },
      dist: { integrity: hashA },
    },
    'fast-uri',
    '3.1.0',
    pinA.sha512,
  )
  assert.equal(verifiedIntegrity, true)
  const parsed = fields(parse(json))
  assert.equal(parsed.get('name'), 'fast-uri')
  assert.deepEqual(parsed.get('peerDependencies'), { vite: '^8.0.0' })
  assert.deepEqual(parsed.get('os'), ['linux'])
  assert.equal(parsed.has('bin'), false)
  assert.equal(parsed.has('scripts'), false)

  assert.throws(
    () =>
      sanitizeYarnManifest(
        { name: 'fast-uri', version: '3.1.0', dist: { integrity: hashB } },
        'fast-uri',
        '3.1.0',
        pinA.sha512,
      ),
    integrityMismatch,
  )
  assert.throws(
    () => sanitizeYarnManifest({ name: 'other', version: '3.1.0' }, 'fast-uri', '3.1.0'),
    manifestMismatch,
  )
})

test('yarnManifestHandler restricts requests to locked pins, caches responses, and falls back when dist.integrity is absent', async () => {
  const pins = new Map<string, PackagePin>([
    ['/fast-uri/-/fast-uri-3.1.0.tgz', pinA],
    ['/@scope/pkg/-/pkg-1.2.3.tgz', pinB],
  ])
  const names = new Map<string, string>([
    ['/fast-uri/-/fast-uri-3.1.0.tgz', 'fast-uri'],
    ['/@scope/pkg/-/pkg-1.2.3.tgz', '@scope/pkg'],
  ])
  let metaCalls = 0
  let archiveCalls = 0
  const fallbackTgz = await packGzipTar([
    {
      path: 'package/package.json',
      bytes: encoder.encode(
        JSON.stringify({ name: '@scope/pkg', version: '1.2.3', os: ['linux'] }),
      ),
    },
  ])
  const handler = yarnManifestHandler(
    pins,
    names,
    () => {},
    async (name, version) => {
      metaCalls++
      if (name === 'fast-uri') {
        return encoder.encode(JSON.stringify({ name, version, dist: { integrity: hashA } }))
      }
      // Omit dist.integrity to test fallback to SHA-512 verified tarball.
      return encoder.encode(JSON.stringify({ name, version }))
    },
    async () => {
      archiveCalls++
      return fallbackTgz
    },
  )

  assert.equal(
    (
      await handler(
        new Request('http://npm.invalid/fast-uri/-/fast-uri-3.1.0.tgz', { method: 'POST' }),
      )
    ).status,
    403,
  )
  assert.equal(
    (await handler(new Request('https://other.invalid/fast-uri/-/fast-uri-3.1.0.tgz'))).status,
    403,
  )
  assert.equal(
    (await handler(new Request('http://npm.invalid/fast-uri/-/fast-uri-3.1.0.tgz?x=1'))).status,
    403,
  )
  assert.equal(
    (await handler(new Request('http://npm.invalid/unknown/-/unknown-1.0.0.tgz'))).status,
    404,
  )

  const res1 = await handler(new Request('http://npm.invalid/fast-uri/-/fast-uri-3.1.0.tgz'))
  const res2 = await handler(new Request('http://npm.invalid/fast-uri/-/fast-uri-3.1.0.tgz'))
  assert.equal(res1.status, 200)
  assert.equal(res2.status, 200)
  assert.equal(metaCalls, 1)
  const extracted = await extractTarPackageJsons(new Uint8Array(await res1.arrayBuffer()))
  assert.equal(fields(parse(decoder.decode(extracted.get('package.json')))).get('name'), 'fast-uri')

  const resFallback = await handler(new Request('http://npm.invalid/@scope/pkg/-/pkg-1.2.3.tgz'))
  assert.equal(resFallback.status, 200)
  assert.equal(archiveCalls, 1)

  const preload = yarnPreloadScript('24.24.0')
  assert.ok(preload.includes("'x64'"))
  assert.ok(preload.includes('"v24.24.0"'))
})

test('hydrates only installed Yarn packages once per version, keeps nested manifests, and joins cleanly with base tar', async () => {
  const byPackage = new Map<string, PackagePin>([
    ['fast-uri\u00003.1.0', pinA],
    ['@scope/pkg\u00001.2.3', pinB],
  ])
  const tgzA = await packGzipTar([
    {
      path: 'package/package.json',
      bytes: encoder.encode('{"name":"fast-uri","version":"3.1.0"}'),
    },
    {
      path: 'package/benchmark/package.json',
      bytes: encoder.encode('{"name":"benchmark","version":"1.0.0"}'),
    },
    { path: 'package/index.js', bytes: encoder.encode('module.exports = {}\n') },
  ])
  const tgzB = await packGzipTar([
    {
      path: 'package/package.json',
      bytes: encoder.encode('{"name":"@scope/pkg","version":"1.2.3"}'),
    },
  ])
  const fetched: string[] = []
  const manifestsTar = await hydrateInstalledYarnManifests(
    [
      { dir: 'app/node_modules/fast-uri', name: 'fast-uri', version: '3.1.0' },
      { dir: 'app/node_modules/other/node_modules/fast-uri', name: 'fast-uri', version: '3.1.0' },
      { dir: 'app/node_modules/@scope/pkg', name: '@scope/pkg', version: '1.2.3' },
    ],
    byPackage,
    { path: 'app/package.json', bytes: encoder.encode('{"name":"demo","version":"4.0.0"}') },
    () => {},
    async (pin) => {
      fetched.push(pin.url)
      return pin.url === pinA.url ? tgzA : tgzB
    },
  )

  // fast-uri was installed at two paths but downloaded once.
  assert.equal(fetched.length, 2)
  const files = extractUncompressedTarEntries(manifestsTar)
  assert.deepEqual([...files.keys()].toSorted(), [
    'app/node_modules/@scope/pkg/package.json',
    'app/node_modules/fast-uri/benchmark/package.json',
    'app/node_modules/fast-uri/package.json',
    'app/node_modules/other/node_modules/fast-uri/benchmark/package.json',
    'app/node_modules/other/node_modules/fast-uri/package.json',
    'app/package.json',
  ])

  // Resulting tar joins cleanly with an Alpine base tar via joinRunner.
  const baseTar = packTar([{ path: 'etc/alpine-release', bytes: encoder.encode('3.25.1\n') }])
  const joined = joinRunner(manifestsTar, baseTar)
  const joinedFiles = extractUncompressedTarEntries(joined, { filter: () => true })
  assert.ok(joinedFiles.has('etc/alpine-release'))
  assert.ok(joinedFiles.has('app/node_modules/fast-uri/benchmark/package.json'))

  // Fails closed on unpinned installed package or mismatched tarball manifest.
  await assert.rejects(
    hydrateInstalledYarnManifests(
      [{ dir: 'app/node_modules/ghost', name: 'ghost', version: '1.0.0' }],
      byPackage,
      undefined,
      () => {},
      async () => tgzA,
    ),
    notInLock,
  )
  await assert.rejects(
    hydrateInstalledYarnManifests(
      [{ dir: 'app/node_modules/@scope/pkg', name: '@scope/pkg', version: '1.2.3' }],
      byPackage,
      undefined,
      () => {},
      async () => tgzA,
    ),
    manifestMismatch,
  )
})

test('targetFor parses runnerYarn, staticAlpine, and runtime downloads, and staticAlpineFiles validates APK names', async () => {
  const jsFiles = new Map([['package.json', encoder.encode('{}')]])
  const yarnRecipe = encoder.encode(
    JSON.stringify({
      images: ['node:24-alpine'],
      goEntry: '',
      jsEntry: '',
      runnerYarn: {
        base: 'node:24-alpine',
        workdir: '/app',
        apk: ['tzdata', 'tini'],
        upgrade: true,
        removeNpm: true,
        copyPackageJson: true,
      },
    }),
  )
  const yarnTarget = targetFor(jsFiles, '', yarnRecipe)
  assert.deepEqual(yarnTarget.runnerYarn, {
    base: 'node:24-alpine',
    workdir: '/app',
    apk: ['tzdata', 'tini'],
    upgrade: true,
    removeNpm: true,
    copyPackageJson: true,
  })
  assert.equal(targetFor(jsFiles, 'server.js', yarnRecipe).runnerYarn, undefined)

  const alpineRecipe = encoder.encode(
    JSON.stringify({
      images: ['alpine:3.25'],
      goEntry: '',
      jsEntry: '',
      staticAlpine: { base: 'alpine:3.25', packages: ['tzdata', 'lighttpd'] },
    }),
  )
  assert.deepEqual(targetFor(jsFiles, '', alpineRecipe).staticAlpine, {
    base: 'alpine:3.25',
    packages: ['tzdata', 'lighttpd'],
    upgrade: false,
  })

  const goFiles = new Map([['go.mod', encoder.encode('module example.org/app\n')]])
  const goRecipe = encoder.encode(
    JSON.stringify({
      images: ['alpine:3.25.0'],
      goEntry: '',
      jsEntry: '',
      runtime: {
        inventoryOnly: true,
        base: 'alpine:3.25.0',
        binary: '/bin/k9s',
        packages: ['ca-certificates'],
        upgrade: false,
        links: [],
        downloads: [
          {
            url: 'https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl',
            path: '/usr/local/bin/kubectl',
            executable: true,
          },
        ],
      },
    }),
  )
  assert.deepEqual(targetFor(goFiles, '', goRecipe).runtime?.downloads, [
    {
      url: 'https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl',
      path: '/usr/local/bin/kubectl',
      executable: true,
    },
  ])

  await assert.rejects(
    staticAlpineFiles({ base: 'alpine:3.25', packages: ['../bad'], upgrade: false }, () => {}),
    invalidApk,
  )
})
