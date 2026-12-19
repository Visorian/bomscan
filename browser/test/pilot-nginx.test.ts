import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { array, fields, parse } from '../../shared/json.ts'
import { dockerLibraryManifest, dockerLibraryReport } from '../pilot/nginx-report.ts'
import { alpineInventory, alpinePackages } from '../pilot/nginx.ts'

const raw = 'https://raw.githubusercontent.com/docker-library/repo-info'
const history =
  'https://api.github.com/repos/docker-library/repo-info/commits?path=repos/nginx/remote/stable-alpine.md&per_page=3&page=1'
const manifest = `sha256:${'a'.repeat(64)}`
const index = `sha256:${'b'.repeat(64)}`
const id = `sha256:${'c'.repeat(64)}`
const arm64 = `sha256:${'d'.repeat(64)}`
const older = 'a'.repeat(40)
const newer = 'b'.repeat(40)
const remote = [
  '## `nginx:stable-alpine`',
  `$ docker pull nginx@${index}`,
  '### `nginx:stable-alpine` - linux; amd64',
  `$ docker pull nginx@${manifest}`,
  `- Image ID: \`${id}\``,
  '### `nginx:stable-alpine` - linux; arm64',
  `$ docker pull nginx@${arm64}`,
].join('\n')
const local = [
  '# `nginx:1.30.0-alpine`',
  `- Image ID: \`${id}\``,
  '- Arch: `linux`/`amd64`',
  '## `apk` (`.apk`-based packages)',
  '### `apk` package: `alpine-release`',
  '',
  '```console',
  'alpine-release-3.23.1-r0 description:',
  'Alpine release data',
  'alpine-release-3.23.1-r0 license:',
  'MIT',
  '```',
  '### `apk` package: `libstdc++`',
  '',
  '```console',
  'libstdc++-15.2.0-r2 description:',
  'GNU C++ standard library',
  'libstdc++-15.2.0-r2 license:',
  'GPL-2.0-or-later AND LGPL-2.1-or-later',
  '```',
].join('\n')
const current = `${raw}/master/repos/nginx`
const remotePath = `${current}/remote/stable-alpine.md`
const localPath = `${current}/local/stable-alpine.md`
const log = (): void => {}

async function withReports(data: Map<string, string>, run: () => Promise<void>) {
  const saved = globalThis.fetch
  try {
    globalThis.fetch = async (input, init) => {
      assert.equal(init?.credentials, 'omit')
      assert.equal(init.redirect, 'error')
      assert.equal(init.referrerPolicy, 'no-referrer')
      const url = input instanceof Request ? input.url : String(input)
      const text = data.get(url)
      assert.ok(text !== undefined, url)
      return new Response(text, { status: text === '' ? 404 : 200 })
    }
    await run()
  } finally {
    globalThis.fetch = saved
  }
}

test('retired tags use the latest archived amd64 image and preserve the original APK report', async () => {
  const url = `${raw}/${older}/repos/nginx`
  const responses = new Map([
    [remotePath, ''],
    [history, JSON.stringify([{ sha: newer }, { sha: older }])],
    [`${raw}/${newer}/repos/nginx/remote/stable-alpine.md`, ''],
    [`${url}/remote/stable-alpine.md`, remote],
    [`${url}/local/stable-alpine.md`, local],
  ])
  await withReports(responses, async () => {
    const result = await alpineInventory('docker.io/library/nginx:stable-alpine', 'web', log)
    assert.equal(await result.artifact.text(), local)
    assert.equal(result.components, 3)
    assert.ok(result.sbom)
    const doc = fields(parse(await result.sbom.text()))
    const metadata = fields(doc.get('metadata'))
    const references = array(fields(metadata.get('component')).get('externalReferences'))
    assert.deepEqual(references[1], {
      type: 'documentation',
      url: `${url}/local/stable-alpine.md`,
      hashes: [{ alg: 'SHA-256', content: createHash('sha256').update(local).digest('hex') }],
    })
    const [, library, os] = array(doc.get('components'))
    assert.equal(
      fields(library).get('purl'),
      'pkg:apk/alpine/libstdc%2B%2B@15.2.0-r2?arch=x86_64&distro=alpine-3.23.1',
    )
    assert.deepEqual(fields(library).get('licenses'), [
      { license: { name: 'GPL-2.0-or-later AND LGPL-2.1-or-later' } },
    ])
    assert.equal(fields(os).get('type'), 'operating-system')
    assert.equal(fields(os).get('version'), '3.23.1')
    assert.ok(!doc.has('dependencies'))
  })
})

test('old index pins require the corresponding platform config across asynchronous report updates', async () => {
  const first = 'c'.repeat(40)
  const second = 'd'.repeat(40)
  const updated = `${raw}/${newer}/repos/nginx/local/stable-alpine.md`
  const responses = new Map([
    [remotePath, remote.replace(index, arm64)],
    [history, JSON.stringify([{ sha: first }, { sha: second }, { sha: newer }])],
    [history.replace('&page=1', '&page=2'), JSON.stringify([{ sha: older }])],
    [`${raw}/${first}/repos/nginx/remote/stable-alpine.md`, remote.replace(index, arm64)],
    [`${raw}/${second}/repos/nginx/remote/stable-alpine.md`, remote.replace(index, arm64)],
    [`${raw}/${newer}/repos/nginx/remote/stable-alpine.md`, remote.replace(index, arm64)],
    [`${raw}/${older}/repos/nginx/remote/stable-alpine.md`, remote],
    [`${raw}/${older}/repos/nginx/local/stable-alpine.md`, local.replace(id, arm64)],
    [updated, local],
  ])
  await withReports(responses, async () => {
    const info = await dockerLibraryReport(`nginx:stable-alpine@${index}`, log)
    assert.equal(info.localURL, updated)
    assert.equal(info.id, id)
    assert.equal(info.index, index)
    assert.equal(info.manifest, manifest)
    assert.equal(info.remote, remote)
  })
})

test('reads only the selected builder architecture without waiting for package metadata', async () => {
  const builder = remote
    .replaceAll('nginx:stable-alpine', 'golang:1.26')
    .replaceAll('pull nginx@', 'pull golang@')
    .replace(manifest, `${manifest}\nENV GOLANG_VERSION=1.26.12`)
    .replace(arm64, `${arm64}\nENV GOLANG_VERSION=1.26.10`)
  const data = new Map([[`${raw}/master/repos/golang/remote/1.26.md`, builder]])
  await withReports(data, async () => {
    const report = await dockerLibraryManifest(`golang:1.26@${manifest}`, log)
    assert.equal(report.image, 'golang')
    assert.equal(report.remote, builder)
    assert.ok(report.amd64.includes('ENV GOLANG_VERSION=1.26.12'))
    assert.ok(!report.amd64.includes('ENV GOLANG_VERSION=1.26.10'))
  })
})

const missing = /No matching Docker Library report/u
const unrelated = /No Docker Library package report matches/u
test('only an index or amd64 manifest pin can identify a matching linux/amd64 report', async () => {
  const data = new Map([
    [remotePath, remote],
    [localPath, local],
  ])
  await withReports(data, async () => {
    const base = `nginx:stable-alpine@${manifest}`
    assert.equal((await dockerLibraryReport(base, log)).id, id)
    data.set(history, '[]')
    await assert.rejects(dockerLibraryReport(`nginx:stable-alpine@${arm64}`, log), missing)
    await assert.rejects(dockerLibraryReport(`nginx:stable-alpine@${id}`, log), missing)
    data.set(localPath, local.replace(id, arm64))
    await assert.rejects(dockerLibraryReport(base, log), unrelated)
    data.set(localPath, local.replace('amd64', 'arm64'))
    await assert.rejects(dockerLibraryReport(base, log), unrelated)
  })
})

test('recognizes the original amd64 minirootfs when alpine-release was not packaged', () => {
  const olderReport = local.replaceAll('alpine-release', 'base-files')
  const add = 'ADD alpine-minirootfs-3.19.9-x86_64.tar.gz /'
  assert.equal(alpinePackages(olderReport, add).version, '3.19.9')
  assert.equal(alpinePackages(olderReport, `${add} # buildkit`).version, '3.19.9')
  assert.throws(() => alpinePackages(olderReport, add.replace('x86_64', 'aarch64')))
})

test('rejects duplicate or truncated package records and mismatched license versions', () => {
  assert.throws(() => alpinePackages(local.replace('libstdc++', 'alpine-release')))
  assert.throws(() => alpinePackages(local.slice(0, -4)))
  assert.throws(() => alpinePackages(local.replace('15.2.0-r2 license:', '16.0.0-r1 license:')))
})
