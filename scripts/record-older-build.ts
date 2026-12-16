/*
 * Records the GitHub responses for an older elysia build, whose bun.lock still installed versions
 * the recorded branch head has since dropped, by running the collector against the real API. The
 * branch head comes from lockfiles.json, so only what that build adds is recorded: its commit, its
 * tree and the lockfiles that differ from the head's.
 *
 *   bun scripts/record-older-build.ts <credentials directory>
 *
 * The directory holds `token`. Each response keeps only the fields the collector reads. A
 * credential found in the output stops the run.
 */
import { execFileSync } from 'node:child_process'
import { readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { openDatabase } from '../server/database.ts'
import { parseRecordings, replayGitHub } from '../server/github-replay.ts'
import type { Recording } from '../server/github-replay.ts'
import { GitHub } from '../server/github.ts'
import { recordBuiltCommit, refreshLockfiles } from '../server/lockfile-collector.ts'
import { isBunContext, lockfileSupport } from '../server/lockfile-formats.ts'
import { provideOsvScanner } from '../server/osv-scanner.ts'
import { array, fields, parse } from '../shared/json.ts'

/** elysia's "update @types/bun to version 1.3.0" of 2025-10-17; keep in step with server/findings-feed.test.ts. */
const repository = 'elysiajs/elysia'
const build = '2402d0c4334fe6436d14d6e06949e71c10aafc25'

const fixtures = fileURLToPath(new URL('../server/fixtures/github/', import.meta.url))
const output = join(fixtures, 'older-build.json')
const root = fileURLToPath(new URL('..', import.meta.url))
const [credentials] = process.argv.slice(2)
if (credentials === undefined) {
  process.stderr.write('Usage: bun scripts/record-older-build.ts <credentials directory>\n')
  process.exit(1)
}
const token = (await readFile(join(credentials, 'token'), 'utf8')).trim()

function pick(value: unknown, names: readonly string[]): unknown {
  const data = fields(value)
  const picked: unknown = Object.fromEntries(
    names.filter((name) => data.has(name)).map((name) => [name, data.get(name)]),
  )
  return picked
}

function scrub(path: string, status: number, body: unknown): unknown {
  if (status >= 400) {
    return pick(body, ['message', 'status'])
  }
  if (path.includes('/git/trees/')) {
    const entries = array(fields(body).get('tree')).filter((entry) => {
      const file = fields(entry)
      const name = String(file.get('path'))
      return file.get('type') === 'blob' && (lockfileSupport(name) !== null || isBunContext(name))
    })
    return {
      sha: fields(body).get('sha'),
      tree: entries.map((entry) => pick(entry, ['path', 'type', 'sha', 'size'])),
      truncated: fields(body).get('truncated'),
    }
  }
  if (path.includes('/git/commits/')) {
    return { sha: fields(body).get('sha'), tree: pick(fields(body).get('tree'), ['sha']) }
  }
  if (path.includes('/git/blobs/')) {
    return pick(body, ['sha', 'size', 'encoding', 'content'])
  }
  throw new Error(`The recorder has no scrub rule for ${path}.`)
}

const recorded = parseRecordings(parse(await readFile(join(fixtures, 'lockfiles.json'), 'utf8')))
const known = new Set(recorded.map((recording) => recording.request.url))
const replay = replayGitHub(recorded, token)
const recordings = new Map<string, Recording>()

/** Answers what lockfiles.json has, and records what it lacks from the real API. */
const request: typeof fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : String(input))
  if (known.has(url.href)) {
    return await replay(input, init)
  }
  const response = await fetch(url, init)
  const body = scrub(url.pathname, response.status, await response.json())
  recordings.set(url.href, {
    request: { body: null, identity: 'token', method: init?.method ?? 'GET', url: url.href },
    response: { body, link: null, location: null, status: response.status },
  })
  return Response.json(body, { status: response.status })
}

const github = new GitHub({ auth: 'token', personalAccessToken: token }, request)
const scanner = await provideOsvScanner(join(root, '.data', 'tools'))
const scratch = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-record-build.XXXXXX'], {
  encoding: 'utf8',
}).trim()
try {
  const database = await openDatabase(join(scratch, 'bomscan.db'))
  try {
    const collector = { database, github, scanner }
    await refreshLockfiles(collector, [repository])
    const report = await recordBuiltCommit(collector, repository, build)
    process.stdout.write(`${JSON.stringify(report, null, 1)}\n`)
  } finally {
    await database.close()
  }
} finally {
  github.close()
  await rm(scratch, { force: true, recursive: true })
}

const text = `${JSON.stringify([...recordings.values()], null, 2)}\n`
if (text.includes(token)) {
  throw new Error('older-build.json would contain the token; nothing was written.')
}
await writeFile(output, text)
process.stdout.write(`older-build.json: ${recordings.size} exchanges, ${text.length} bytes\n`)
