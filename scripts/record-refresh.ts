/*
 * Records the GitHub responses the refresh tests replay, by running the combined refresh itself
 * twice against public repositories through the real API.
 *
 *   bun scripts/record-refresh.ts <credentials directory> [remediation|selection]
 *
 * Without a set name it records `refresh.json`; `remediation` records `remediation.json` for the
 * remediation test, and `selection` records `selection.json` for the selection test. The directory holds `token`. Responses keep only the fields the refresh reads, and trees only the
 * lockfiles, their context and the workflows, so the fixture stays small. A repository that isn't
 * public stops the run, as does the token found in the output.
 */
import { execFileSync } from 'node:child_process'
import { readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { isWorkflow } from '../server/audit-ignores.ts'
import { openDatabase } from '../server/database.ts'
import type { Recording } from '../server/github-replay.ts'
import { GitHub } from '../server/github.ts'
import { isBunContext, lockfileSupport } from '../server/lockfile-formats.ts'
import { provideOsvScanner } from '../server/osv-scanner.ts'
import { refreshRepositories } from '../server/refresh.ts'
import { array, fields } from '../shared/json.ts'

/** The public repositories of each set; keep in step with the tests. */
const sets = {
  // Workflows that pass `--ignore` to `bun audit`.
  refresh: ['darkroomengineering/satus', 'linxule/mcp-music-studio'],
  // diagram-canvas-skill calls `bun-security-fixes.yml`, whose `security-fixes/bun` branch drops
  // vulnerable versions; example-nuxt has nuxt 4.6.4, whose OSV advisories npm's data lacks.
  remediation: ['Visorian/diagram-canvas-skill', 'UQBITZ/example-nuxt'],
  // The public repositories of Visorian in token.json's catalog, by the lowercase names a
  // refresh of the whole owner reads them by. The empty new-repo fixture is synthetic.
  selection: [
    'visorian/azureargus',
    'visorian/diagram-canvas-skill',
    'visorian/envsync',
    'visorian/psmde',
    'visorian/public-workflows',
  ],
} as const

const REPOSITORY_PATH = /^\/repos\/[^/]+\/[^/]+$/u
const root = fileURLToPath(new URL('..', import.meta.url))
const [credentials, set = 'refresh'] = process.argv.slice(2)
if (
  credentials === undefined ||
  (set !== 'refresh' && set !== 'remediation' && set !== 'selection')
) {
  process.stderr.write(
    'Usage: bun scripts/record-refresh.ts <credentials directory> [remediation|selection]\n',
  )
  process.exit(1)
}
const repositories = sets[set]
const fileName = `${set}.json`
const output = fileURLToPath(new URL(`../server/fixtures/github/${fileName}`, import.meta.url))
const token = (await readFile(join(credentials, 'token'), 'utf8')).trim()

function pick(value: unknown, names: readonly string[]): unknown {
  const data = fields(value)
  const picked: unknown = Object.fromEntries(
    names.filter((name) => data.has(name)).map((name) => [name, data.get(name)]),
  )
  return picked
}

function kept(path: string): boolean {
  return lockfileSupport(path) !== null || isBunContext(path) || isWorkflow(path)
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
      return file.get('type') === 'blob' && kept(String(file.get('path')))
    })
    return {
      sha: fields(body).get('sha'),
      tree: entries.map((entry) => pick(entry, ['path', 'type', 'sha', 'size'])),
      truncated: fields(body).get('truncated'),
    }
  }
  if (path.includes('/git/blobs/')) {
    return pick(body, ['sha', 'size', 'encoding', 'content'])
  }
  if (path.endsWith('/actions/artifacts')) {
    return {
      artifacts: array(fields(body).get('artifacts')).map((artifact) => {
        const data = fields(artifact)
        return {
          created_at: data.get('created_at'),
          expired: data.get('expired'),
          id: data.get('id'),
          name: data.get('name'),
          workflow_run: pick(data.get('workflow_run'), [
            'head_branch',
            'repository_id',
            'head_repository_id',
          ]),
        }
      }),
      total_count: fields(body).get('total_count'),
    }
  }
  throw new Error(`The recorder has no scrub rule for ${path}.`)
}

/** Records each exchange once, and hands the refresh the scrubbed response it records. */
function recorder(recordings: Map<string, Recording>): typeof fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    const response = await fetch(url, init)
    if (response.headers.get('link') !== null) {
      throw new Error(`${url.href} has more pages than the recorder keeps.`)
    }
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
const scratch = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-record-refresh.XXXXXX'], {
  encoding: 'utf8',
}).trim()

try {
  const database = await openDatabase(join(scratch, 'bomscan.db'))
  try {
    await refreshRepositories(database, github, scanner, repositories)
    const second = await refreshRepositories(database, github, scanner, repositories)
    process.stdout.write(`${JSON.stringify(second, null, 1)}\n`)
  } finally {
    await database.close()
  }
} finally {
  github.close()
  await rm(scratch, { force: true, recursive: true })
}

const text = `${JSON.stringify([...recordings.values()], null, 2)}\n`
if (text.includes(token)) {
  throw new Error(`${fileName} would contain the token; nothing was written.`)
}
await writeFile(output, text)
process.stdout.write(`${fileName}: ${recordings.size} exchanges, ${text.length} bytes\n`)
