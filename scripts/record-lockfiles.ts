/*
 * Records the GitHub responses the lockfile tests replay, from public repositories, by running
 * the collector itself against the real API.
 *
 *   bun scripts/record-lockfiles.ts <credentials directory>
 *
 * The directory holds `token`. Each response keeps only the fields the collector reads, and trees
 * only the files it could read, so the fixture stays small. A repository that isn't public stops
 * the run, as does a credential found in the output.
 */
import { execFileSync } from 'node:child_process'
import { readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { openDatabase } from '../server/database.ts'
import type { Recording } from '../server/github-replay.ts'
import { GitHub } from '../server/github.ts'
import {
  commitHead,
  recordBuiltCommit,
  refreshAt,
  refreshLockfiles,
} from '../server/lockfile-collector.ts'
import type { Collector } from '../server/lockfile-collector.ts'
import { isBunContext, lockfileSupport } from '../server/lockfile-formats.ts'
import { provideOsvScanner } from '../server/osv-scanner.ts'
import { array, fields } from '../shared/json.ts'

/** The public repositories and commits the tests read; keep in step with the tests. */
const fixture = {
  // A clean merge whose tree equals its second parent's.
  merge: {
    commit: '767bad1b979fce70b434763501a2523fd2e0fb9f',
    parent: 'be31c273d62fda7c3e4e71815b3becd9bdae5996',
  },
  // A commit that left merge conflict markers in package-lock.json, and its readable parent.
  conflict: {
    bad: '9dd3739bd0b5349250d10f5fc9f7a7f25bbff919',
    good: '9a2d768567dc70ee7d59a0aaf85d2c479928e920',
    repository: 'dimdengd/ultimate-ws',
  },
  // An older elysia build with another bun.lock, and a commit that doesn't exist.
  built: ['be31c273d62fda7c3e4e71815b3becd9bdae5996', '0000000000000000000000000000000000000000'],
  repositories: [
    'antfu-collective/ni',
    'elysiajs/elysia',
    'junegunn/fzf',
    'anomalyco/opentui',
    'vitejs/create-vite-app',
  ],
}

const REPOSITORY_PATH = /^\/repos\/[^/]+\/[^/]+$/u
const output = fileURLToPath(new URL('../server/fixtures/github/lockfiles.json', import.meta.url))
const root = fileURLToPath(new URL('..', import.meta.url))
const [credentials] = process.argv.slice(2)
if (credentials === undefined) {
  process.stderr.write('Usage: bun scripts/record-lockfiles.ts <credentials directory>\n')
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
  if (REPOSITORY_PATH.test(path)) {
    if (fields(body).get('private') !== false) {
      throw new Error(`${path} is not a public repository; nothing was written.`)
    }
    return pick(body, ['full_name', 'private', 'default_branch'])
  }
  if (path.includes('/branches/')) {
    const commit = fields(fields(body).get('commit'))
    return {
      commit: {
        commit: { tree: pick(fields(commit.get('commit')).get('tree'), ['sha']) },
        sha: commit.get('sha'),
      },
      name: fields(body).get('name'),
    }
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

/** Records each exchange once, and hands the collector the scrubbed response it records. */
function recorder(recordings: Map<string, Recording>): typeof fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    const response = await fetch(url, init)
    const body = scrub(url.pathname, response.status, await response.json())
    if (!recordings.has(url.href)) {
      recordings.set(url.href, {
        request: { body: null, identity: 'token', method: init?.method ?? 'GET', url: url.href },
        response: { body, link: null, location: null, status: response.status },
      })
    }
    return Response.json(body, { status: response.status })
  }
}

const recordings = new Map<string, Recording>()
const github = new GitHub({ auth: 'token', personalAccessToken: token }, recorder(recordings))
const scanner = await provideOsvScanner(join(root, '.data', 'tools'))
const scratch = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-record-lockfiles.XXXXXX'], {
  encoding: 'utf8',
}).trim()

/** Runs one test scenario against a fresh database. */
async function scenario(
  name: string,
  steps: (collector: Collector) => Promise<unknown>,
): Promise<void> {
  const database = await openDatabase(join(scratch, `${name}.db`))
  try {
    const result = await steps({ database, github, scanner })
    process.stdout.write(`${name}: ${JSON.stringify(result, null, 1)}\n`)
  } finally {
    await database.close()
  }
}

try {
  await scenario('refresh', async (collector) => {
    await refreshLockfiles(collector, fixture.repositories)
    return await refreshLockfiles(collector, fixture.repositories)
  })
  await scenario('merge', async (collector) => {
    const parent = await commitHead(github, 'elysiajs/elysia', fixture.merge.parent)
    const merge = await commitHead(github, 'elysiajs/elysia', fixture.merge.commit)
    await refreshAt(collector, 'elysiajs/elysia', 'main', parent)
    return await refreshAt(collector, 'elysiajs/elysia', 'main', merge)
  })
  await scenario('conflict', async (collector) => {
    const { repository } = fixture.conflict
    await refreshAt(
      collector,
      repository,
      'main',
      await commitHead(github, repository, fixture.conflict.good),
    )
    return await refreshAt(
      collector,
      repository,
      'main',
      await commitHead(github, repository, fixture.conflict.bad),
    )
  })
  await scenario('built', async (collector) => {
    const [head] = await refreshLockfiles(collector, ['elysiajs/elysia'])
    // The build of the branch head reuses every stored lockfile.
    await recordBuiltCommit(collector, 'elysiajs/elysia', head?.commit ?? '')
    const [older = '', missing = ''] = fixture.built
    return [
      await recordBuiltCommit(collector, 'elysiajs/elysia', older),
      await recordBuiltCommit(collector, 'elysiajs/elysia', missing),
    ]
  })
  // The conflict repository's metadata proves it is public.
  await github.get(`/repos/${fixture.conflict.repository}`)
} finally {
  github.close()
  await rm(scratch, { force: true, recursive: true })
}

const text = `${JSON.stringify([...recordings.values()], null, 2)}\n`
if (text.includes(token)) {
  throw new Error('lockfiles.json would contain the token; nothing was written.')
}
await writeFile(output, text)
process.stdout.write(`lockfiles.json: ${recordings.size} exchanges, ${text.length} bytes\n`)
