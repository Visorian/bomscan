import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { nodeAlpineDockerfile } from '../pilot/official.ts'
import { nodeAlpineInputs, runnerAlpine } from '../pilot/runner-alpine.ts'

const source = [
  'FROM alpine:3.24',
  'ENV NODE_VERSION=24.14.2',
  'RUN apk add --no-cache \\',
  '    libatomic \\',
  '    libstdc++ \\',
  '    && apk add --no-cache --virtual .build-deps curl gnupg \\',
  '    && curl -fsSLO "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-$ARCH-musl.tar.xz"',
  'ENV YARN_VERSION=1.22.22',
].join('\n')

test('extracts runtime packages and exact releases from the official Node Alpine recipe', () => {
  const plan = nodeAlpineInputs(source)
  assert.deepEqual(plan, {
    base: 'alpine:3.24',
    version: '24.14.2',
    yarn: '1.22.22',
    packages: ['libatomic', 'libstdc++'],
  })
  const newer = source.slice(0, source.lastIndexOf('ENV')).replace('libatomic', '')
  assert.deepEqual(nodeAlpineInputs(newer), { ...plan, yarn: undefined, packages: ['libstdc++'] })
  for (const [literal, replacement] of [
    ['alpine:3.24', 'alpine:latest'],
    ['libatomic', '$(uname)'],
    ['1.22.22', '$VERSION'],
    ['linux-$ARCH-musl', 'linux-$ARCH'],
  ] as const) {
    assert.throws(() => nodeAlpineInputs(source.replace(literal, replacement)))
  }
})

const raw = 'https://raw.githubusercontent.com'
const library = `${raw}/docker-library/official-images`
const dockerNode = 'https://github.com/nodejs/docker-node.git'
const catalog = 'a'.repeat(40)
const ref = 'b'.repeat(40)
const tag = '24.14.2-alpine'
const missing = /Missing official Node Alpine recipe/u

test('resolves a retired patch only through an exact Docker Library tag and pinned Dockerfile', async () => {
  const original = globalThis.fetch
  const responses = new Map([
    [`${library}/master/library/node`, `GitRepo: ${dockerNode}\n\nTags: 24-alpine`],
    [
      'https://api.github.com/repos/docker-library/official-images/commits?path=library/node&per_page=100',
      JSON.stringify([{ sha: catalog, commit: { message: 'Node.js v24.14.2' } }]),
    ],
    [`${raw}/nodejs/docker-node/${ref}/24/alpine3.24/Dockerfile`, source],
  ])
  const url = `${library}/${catalog}/library/node`
  const record = `GitRepo: ${dockerNode}\n\nTags: ${tag}\nGitCommit: ${ref}\nDirectory: 24/alpine3.24`
  try {
    globalThis.fetch = async (input, init) => {
      assert.equal(init?.credentials, 'omit')
      assert.equal(init.redirect, 'error')
      const request = input instanceof Request ? input.url : String(input)
      const body = responses.get(request)
      assert.ok(body !== undefined, request)
      return new Response(body)
    }
    responses.set(url, record)
    assert.deepEqual(await nodeAlpineDockerfile(`docker.io/library/node:${tag}`), {
      file: source,
      ref,
    })
    for (const invalid of [
      record.replace(tag, '24.14.20-alpine'),
      record.replace(dockerNode, 'https://example.org/node.git'),
      record.replace('24/alpine3.24', '../alpine3.24'),
      record.replace(ref, 'main'),
    ]) {
      responses.set(url, invalid)
      // oxlint-disable-next-line no-await-in-loop -- each check replaces the same catalog.
      await assert.rejects(nodeAlpineDockerfile(`node:${tag}`), missing)
    }
  } finally {
    globalThis.fetch = original
  }
})

const unexpected = /Invalid runner APK packages/u
test('rejects runner repository options and paths before reading any inputs', async () => {
  await Promise.all(
    ['--allow-untrusted', '/tmp/package.apk', 'curl -v'].map(async (pkg) => {
      await assert.rejects(
        runnerAlpine('node:alpine', [pkg], () => {}),
        unexpected,
      )
    }),
  )
})
