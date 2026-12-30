import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { parseFindingsFeed } from '../../shared/findings-model.ts'
import type { BuildRequest, FeedRepository } from '../../shared/findings-model.ts'
import { array, fields } from '../../shared/json.ts'
import type { BuildResult } from '../pilot/messages.ts'

function settled(result: unknown): EventTarget {
  const pending = Object.assign(new EventTarget(), { result })
  queueMicrotask(() => {
    pending.dispatchEvent(new Event('success'))
  })
  return pending
}

/** The part of IndexedDB the store uses, in memory. */
function memoryDatabase(): { open: () => EventTarget } {
  const rows = new Map<string, unknown>()
  const store = {
    delete: (key: string) => rows.delete(key),
    get: (key: string) => settled(structuredClone(rows.get(key))),
    getAll: () => settled(structuredClone([...rows.values()])),
    put: (value: unknown, key: string) => rows.set(key, structuredClone(value)),
  }
  const database = {
    transaction: () => {
      const transaction = Object.assign(new EventTarget(), { objectStore: () => store })
      setTimeout(() => {
        transaction.dispatchEvent(new Event('complete'))
      })
      return transaction
    },
  }
  return { open: () => settled(database) }
}

Object.assign(globalThis, {
  indexedDB: memoryDatabase(),
  location: new URL('https://example.org/demo.html'),
})
const { buildChanged, directApi, saveBuild } = await import('../loader/direct.ts')

const oldCommit = 'a'.repeat(40)
const newCommit = 'b'.repeat(40)
const request: BuildRequest = {
  directory: '',
  entry: '',
  pythonVersion: '3.14',
  ref: '',
  repository: 'org/app',
  scripts: 'auto',
}
const { signal } = new AbortController()

/** Runs with GitHub naming `head` as the latest commit and OSV knowing no vulnerabilities. */
async function serving(head: string, run: (urls: string[]) => Promise<void>): Promise<void> {
  const urls: string[] = []
  const { fetch } = globalThis
  async function answer(input: string, init?: RequestInit): Promise<Response> {
    urls.push(input)
    if (input.startsWith('https://api.github.com/')) {
      return new Response(head)
    }
    const body = fields(await new Response(init?.body ?? null).json())
    return Response.json({ results: array(body.get('queries')).map(() => ({})) })
  }
  Object.assign(globalThis, { fetch: answer })
  try {
    await run(urls)
  } finally {
    Object.assign(globalThis, { fetch })
  }
}

function built(sha: string, workspace?: string): BuildResult {
  const sbom = JSON.stringify({
    bomFormat: 'CycloneDX',
    components: [{ purl: 'pkg:npm/prod@1.0.0' }],
  })
  return {
    outputs: [
      {
        artifact: new File([], 'app.tar'),
        sbom: new File([sbom], 'app.cdx.json'),
        scope: 'Bundle only.',
      },
    ],
    sha,
    ...(workspace === undefined ? {} : { workspace }),
  }
}

async function save(options: Partial<BuildRequest>, result: BuildResult): Promise<string> {
  return await saveBuild({ ...request, ...options }, result, signal, () => {})
}

async function stored(): Promise<readonly FeedRepository[]> {
  return parseFindingsFeed(await directApi('/api/findings')).repositories
}

async function refreshed(): Promise<void> {
  if (fields(await directApi('/api/refresh')).get('running') !== null) {
    await new Promise((resolve) => {
      setTimeout(resolve, 1)
    })
    await refreshed()
  }
}

test('a full build is saved beside an earlier fast scan with its coverage', async () => {
  await serving(oldCommit, async () => {
    const fast = await save({}, built(oldCommit))
    const result = built(oldCommit)
    const [output] = result.outputs
    assert.ok(output)
    output.kind = 'generated'
    const full = await save({ scripts: 'run' }, { ...result, script: 'ran' })
    assert.notEqual(full, fast)
    const entries = await stored()
    const saved = entries.find((entry) => entry.repository === full)
    assert.equal(saved?.build?.script, 'ran')
    assert.equal(saved.images[0]?.artifact, 'generated')
    // Scans saved by earlier versions lack both.
    const earlier = entries.find((entry) => entry.repository === fast)
    assert.deepEqual(earlier?.build, { request, sha: oldCommit })
    assert.equal(earlier.images[0]?.artifact, undefined)
    assert.equal(await save(saved.build.request, built(newCommit)), full)
    await Promise.all(
      [fast, full].map(
        async (name) => await directApi('/api/imports', { body: { name }, method: 'DELETE' }),
      ),
    )
  })
})

test('a build keeps its options for refreshes and replaces only a build with the same ones', async () => {
  await serving(oldCommit, async () => {
    const key = await save({}, built(oldCommit))
    assert.equal(key, 'build:org/app')
    assert.equal(await save({}, built(newCommit, '.')), key)
    const branch = await save({ ref: 'next' }, built(oldCommit))
    const workspace = await save({}, built(oldCommit, 'packages/web'))
    assert.ok(workspace.endsWith('/packages/web'))
    const entries = await stored()
    assert.deepEqual(
      new Set(entries.map((entry) => entry.repository)),
      new Set([key, branch, workspace]),
    )
    assert.deepEqual(entries.find((entry) => entry.repository === key)?.build, {
      request,
      sha: newCommit,
      workspace: '.',
    })
    assert.equal(entries.find((entry) => entry.repository === branch)?.build?.request.ref, 'next')
    assert.equal(
      entries.find((entry) => entry.repository === workspace)?.build?.workspace,
      'packages/web',
    )

    // Matching again and forgetting findings leave the saved mode alone.
    await directApi('/api/refresh', { body: { repository: key }, method: 'POST' })
    await refreshed()
    await directApi('/api/findings', { body: { repository: key }, method: 'DELETE' })
    const entry = (await stored()).find(({ repository }) => repository === key)
    assert.deepEqual(entry?.build, { request, sha: newCommit, workspace: '.' })
    assert.equal(entry.matchedAt, null)

    await Promise.all(
      [key, branch, workspace].map(
        async (name) => await directApi('/api/imports', { body: { name }, method: 'DELETE' }),
      ),
    )
    assert.deepEqual(await stored(), [])
  })
})

test('a saved build is repeated only when its branch names another commit', async () => {
  await serving(newCommit, async (urls) => {
    const saved = { request: { ...request, ref: 'release/1' }, sha: oldCommit }
    assert.equal(await buildChanged(saved, signal), true)
    assert.equal(await buildChanged({ ...saved, sha: newCommit }, signal), false)
    assert.equal(urls[0], 'https://api.github.com/repos/org/app/commits/release%2F1')
  })
})
