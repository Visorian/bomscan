/*
 * Records the GitHub exchanges the image inventory tests replay, through the app's own refresh.
 *
 *   bun scripts/record-image-artifacts.ts <credentials directory> <App ID> <snapshot>
 *
 * The sboms and denied snapshots read Visorian/bomscan's image artifacts on the
 * `feat/plan-1-bomscan` branch, where the Image artifacts workflow published them, and on `main`,
 * where it published none:
 *
 * - sboms: the bomscan-sboms.json artifact the image-sbom action uploaded.
 * - denied: the artifact list read with an installation token limited to Contents and Metadata, as
 *   a token without Actions access reads it.
 * - runs-sboms: read each artifact the sboms snapshot lists again, by ID, and record its
 *   `workflow_run` as GitHub answers it now, without moving the snapshot to newer artifacts.
 * - position-sboms: refresh from the sboms snapshot's artifact exchanges and record where its
 *   build stands on the branch as GitHub answers it now.
 *
 * image-unsupported.json is no snapshot of this script any more: it keeps the one exchange of an
 * earlier refresh of the branch that the reader still makes, recorded while the branch's only image
 * artifact came from a scan script bomscan no longer reads. It can't be recorded again once a
 * bomscan-sboms.json artifact exists.
 *
 * Two snapshots read other artifact lists through the same reader:
 *
 * - fork: python/mypy's `mypy_primer_diffs` artifacts on `master`, where the only one comes from a
 *   pull request of a fork whose branch is also named `master`.
 * - app-pages: Visorian/bomscan's bomscan-sboms.json artifacts on `main`, as the GitHub App reads
 *   them five to a page, so the reader follows GitHub's next-page links.
 * - builds-fork: where two builds of TheAlgorithms/Python's `ty` workflow stand on `master`, whose
 *   newest successful runs come from pull requests of forks whose branch is also named `master`.
 *
 * Storage URLs and their grants become placeholders, and objects keep only the fields bomscan
 * reads. The run fails if a credential or storage grant survives.
 */
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { openDatabase } from '../server/database.ts'
import { installationToken, parseRecordings, replayGitHub } from '../server/github-replay.ts'
import type { Identity, Recording } from '../server/github-replay.ts'
import { GitHub, githubAppToken } from '../server/github.ts'
import type { GitHubAppCredentials } from '../server/github.ts'
import { newestOnBranch, SBOMS } from '../server/image-artifacts.ts'
import { refreshImageInventories } from '../server/image-inventory.ts'
import { buildPosition } from '../server/scanned-build.ts'
import { array, fields, number, parse, string } from '../shared/json.ts'
import { anonymizeAppRecordings, RECORDED_APP } from './recorded-app.ts'
import type { AnonymizedRecordings } from './recorded-app.ts'

const repository = 'Visorian/bomscan'
const branches = ['feat/plan-1-bomscan', 'main']
const fixtures = fileURLToPath(new URL('../server/fixtures/github/', import.meta.url))
const snapshots = new Map([
  ['sboms', 'image-sboms.json'],
  ['denied', 'image-denied.json'],
  ['runs-sboms', 'image-sboms.json'],
  ['fork', 'image-fork.json'],
  ['app-pages', 'image-app-pages.json'],
  ['position-sboms', 'image-sboms.json'],
  ['builds-fork', 'scanned-build-fork.json'],
])
const bearer = /^Bearer /u
const jwtShape = /^[\w-]+\.[\w-]+\.[\w-]+$/u
const [credentials, appId, snapshot = ''] = process.argv.slice(2)
const fixture = snapshots.get(snapshot)
if (credentials === undefined || appId === undefined || fixture === undefined) {
  process.stderr.write(
    `Usage: bun scripts/record-image-artifacts.ts <credentials directory> <App ID> <${[...snapshots.keys()].join('|')}>\n`,
  )
  process.exit(1)
}
const privateKey = await readFile(join(credentials, 'app-private-key.pem'), 'utf8')
const personalToken = (await readFile(join(credentials, 'token'), 'utf8')).trim()
// Storage URLs by the placeholder the app sees instead.
const storage = new Map<string, string>()
// Installation tokens GitHub minted during the run, by the placeholder the app sees instead.
const minted = new Map<string, string>()
// The account of each installation the App lists, by installation ID.
const installations = new Map<string, string>()

/** The named fields of a JSON object, with `extra` fields set after them. */
function pick(
  value: unknown,
  names: readonly string[],
  extra: readonly (readonly [string, unknown])[] = [],
): unknown {
  const data = fields(value)
  const result: unknown = Object.fromEntries([
    ...names.filter((name) => data.has(name)).map((name) => [name, data.get(name)] as const),
    ...extra,
  ])
  return result
}

const artifactFields = ['id', 'name', 'size_in_bytes', 'expired', 'created_at', 'expires_at']
// What bomscan reads of an artifact's run: its branch, and whether it ran in the repository itself.
const artifactRunFields = ['id', 'repository_id', 'head_repository_id', 'head_branch', 'head_sha']

const runFields = [
  'id',
  'workflow_id',
  'head_branch',
  'head_sha',
  'status',
  'conclusion',
  'created_at',
  'updated_at',
  'html_url',
]

/** A listed run, with the repository it ran in and the one its head came from. */
function scrubRun(run: unknown): unknown {
  const data = fields(run)
  const head = data.get('head_repository')
  return pick(run, runFields, [
    ['repository', pick(data.get('repository'), ['id'])],
    ['head_repository', head === null ? null : pick(head, ['id'])],
  ])
}

function scrubArtifact(artifact: unknown): unknown {
  return pick(artifact, artifactFields, [
    ['workflow_run', pick(fields(artifact).get('workflow_run'), artifactRunFields)],
  ])
}

function scrubApp(path: string, body: unknown): unknown {
  if (path.endsWith('/access_tokens')) {
    const account = installations.get(path.split('/')[3] ?? '') ?? 'unknown'
    minted.set(installationToken(account), string(fields(body).get('token')))
    return pick(
      body,
      ['expires_at', 'permissions', 'repository_selection'],
      [['token', installationToken(account)]],
    )
  }
  const kept = array(body).filter(
    (entry) =>
      string(fields(fields(entry).get('account')).get('login')).toLowerCase() === 'visorian',
  )
  for (const entry of kept) {
    installations.set(String(fields(entry).get('id')), 'visorian')
  }
  return kept.map((entry) =>
    pick(
      entry,
      ['id', 'app_id', 'suspended_at', 'repository_selection', 'permissions'],
      [['account', pick(fields(entry).get('account'), ['login', 'id', 'type'])]],
    ),
  )
}

function scrub(path: string, status: number, body: unknown): unknown {
  if (status >= 400) {
    return pick(body, ['message', 'status'])
  }
  if (path === '/app/installations' || path.endsWith('/access_tokens')) {
    return scrubApp(path, body)
  }
  if (path.endsWith('/actions/artifacts')) {
    const artifacts = array(fields(body).get('artifacts')).map((artifact) =>
      scrubArtifact(artifact),
    )
    return { artifacts, total_count: number(fields(body).get('total_count')) }
  }
  if (path.includes('/actions/workflows/')) {
    return {
      total_count: number(fields(body).get('total_count')),
      workflow_runs: array(fields(body).get('workflow_runs')).map((run) => scrubRun(run)),
    }
  }
  if (path.includes('/actions/runs/')) {
    return pick(body, runFields)
  }
  if (path.includes('/compare/')) {
    const base = fields(fields(body).get('base_commit'))
    return pick(
      body,
      ['status', 'ahead_by', 'behind_by'],
      [
        [
          'base_commit',
          {
            commit: { committer: pick(fields(base.get('commit')).get('committer'), ['date']) },
            sha: base.get('sha'),
          },
        ],
      ],
    )
  }
  throw new Error(`The recorder does not know what to keep of ${path}.`)
}

function identityOf(authorization: string | null, tokens: ReadonlySet<string>): Identity {
  if (authorization === null) {
    return 'storage'
  }
  const credential = authorization.replace(bearer, '')
  if (tokens.has(credential)) {
    return 'token'
  }
  if (minted.has(credential)) {
    return `installation:${credential.slice(installationToken('').length)}`
  }
  if (jwtShape.test(credential)) {
    return 'app'
  }
  throw new Error('A request used a credential the recorder does not know.')
}

/** Records each exchange once, and hands the app the scrubbed response it records. */
function recorder(recordings: Recording[], tokens: ReadonlySet<string>): typeof fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    const method = init?.method ?? 'GET'
    const headers = new Headers(init?.headers)
    const identity = identityOf(headers.get('authorization'), tokens)
    // The app holds a placeholder for each installation token; GitHub gets the real one.
    const installation = minted.get((headers.get('authorization') ?? '').replace(bearer, ''))
    if (installation !== undefined) {
      headers.set('Authorization', `Bearer ${installation}`)
    }
    const real = storage.get(url.href)
    const response = await fetch(real ?? url, { ...init, headers })
    const redirect = response.headers.get('location')
    let location: string | null = null
    let body: unknown = null
    if (redirect === null) {
      const text = await response.text()
      body =
        real === undefined
          ? scrub(url.pathname, response.status, JSON.parse(text))
          : JSON.parse(text)
    } else {
      await response.body?.cancel()
      location = `https://storage.recorded.invalid/downloads/${storage.size + 1}`
      storage.set(location, redirect)
    }
    const link = response.headers.get('link')
    const recording: Recording = {
      request: {
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
        identity,
        method,
        url: url.href,
      },
      response: { body, link, location, status: response.status },
    }
    if (
      !recordings.some(
        (known) => known.request.url === url.href && known.request.identity === identity,
      )
    ) {
      recordings.push(recording)
    }
    const replayed = link === null ? {} : { Link: link }
    return location === null
      ? Response.json(body, { headers: replayed, status: response.status })
      : new Response(null, {
          headers: { ...replayed, Location: location },
          status: response.status,
        })
  }
}

/** An installation token for Visorian/bomscan without Actions access; the caller revokes it. */
async function tokenWithoutActions(app: GitHubAppCredentials): Promise<string> {
  const jwt = githubAppToken(app)
  const headers = { Accept: 'application/vnd.github+json', Authorization: `Bearer ${jwt}` }
  const installation = await fetch(`https://api.github.com/repos/${repository}/installation`, {
    headers,
  })
  const id = number(fields(await installation.json()).get('id'))
  const created = await fetch(`https://api.github.com/app/installations/${id}/access_tokens`, {
    body: JSON.stringify({
      permissions: { contents: 'read', metadata: 'read' },
      repositories: [repository.slice(repository.indexOf('/') + 1)],
    }),
    headers,
    method: 'POST',
  })
  return string(fields(await created.json()).get('token'))
}

async function revoke(token: string): Promise<void> {
  await fetch('https://api.github.com/installation/token', {
    headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}` },
    method: 'DELETE',
  })
}

/** Reads Visorian/bomscan's image artifacts through the app's refresh, as `token` reads them. */
async function recordRefresh(
  token: string,
  request: (recordings: Recording[]) => typeof fetch = (recordings) =>
    recorder(recordings, new Set([token])),
): Promise<Recording[]> {
  const recordings: Recording[] = []
  const github = new GitHub({ auth: 'token', personalAccessToken: token }, request(recordings))
  const directory = await mkdtemp(join(tmpdir(), 'bomscan-record-'))
  const database = await openDatabase(join(directory, 'bomscan.db'))
  try {
    await refreshImageInventories(
      database,
      github,
      branches.map((branch) => ({ branch, repository })),
    )
  } finally {
    github.close()
    await database.close()
    await rm(directory, { force: true, recursive: true })
  }
  return recordings
}

/** The recorded snapshot with each listed artifact's run as GitHub answers it now. */
async function recordRuns(): Promise<Recording[]> {
  const recorded = parseRecordings(parse(await readFile(join(fixtures, fixture ?? ''), 'utf8')))
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${personalToken}`,
  }
  return await Promise.all(
    recorded.map(async (recording) => {
      const { pathname } = new URL(recording.request.url)
      if (!pathname.endsWith('/actions/artifacts') || recording.response.status !== 200) {
        return recording
      }
      const body = fields(recording.response.body)
      const artifacts = await Promise.all(
        array(body.get('artifacts')).map(async (artifact) => {
          const id = number(fields(artifact).get('id'))
          const response = await fetch(`https://api.github.com${pathname}/${id}`, { headers })
          if (!response.ok) {
            throw new Error(`Artifact ${id} can't be read again: ${response.status}.`)
          }
          const run = pick(fields(await response.json()).get('workflow_run'), artifactRunFields)
          return pick(artifact, artifactFields, [['workflow_run', run]])
        }),
      )
      const { link, location, status } = recording.response
      return {
        request: recording.request,
        response: {
          body: { artifacts, total_count: body.get('total_count') },
          link,
          location,
          status,
        },
      }
    }),
  )
}

// What the app reads to place a build on its branch.
const positionPath = /\/actions\/(?:runs|workflows)\/|\/compare\//u

/**
 * Answers the artifact exchanges from the recorded snapshot and asks GitHub where the build stands,
 * recording both in the order the app requests them.
 */
function positionRecorder(recorded: readonly Recording[], recordings: Recording[]): typeof fetch {
  const replay = replayGitHub(recorded, personalToken)
  const live = recorder(recordings, new Set([personalToken]))
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    if (positionPath.test(url.pathname)) {
      return await live(input, init)
    }
    const known = recorded.find((recording) => recording.request.url === url.href)
    if (known !== undefined && !recordings.includes(known)) {
      recordings.push(known)
    }
    return await replay(input, init)
  }
}

/** Places each build of `target` on `branch`, as the app does after reading its artifact. */
async function recordPositions(
  target: string,
  branch: string,
  builds: readonly { sha: string; runId: number }[],
): Promise<Recording[]> {
  const recordings: Recording[] = []
  const github = new GitHub(
    { auth: 'token', personalAccessToken: personalToken },
    recorder(recordings, new Set([personalToken])),
  )
  try {
    await Promise.all(
      builds.map(
        async ({ runId, sha }) =>
          await buildPosition(github, target, branch, { runId, runUrl: null, sha }),
      ),
    )
  } finally {
    github.close()
  }
  return recordings
}

/** Reads one artifact list through the reader, as `github` reads it. */
async function recordList(
  github: (request: typeof fetch) => GitHub,
  target: { repository: string; name: string; branch: string; pageSize?: number },
): Promise<Recording[]> {
  const recordings: Recording[] = []
  const client = github(recorder(recordings, new Set([personalToken])))
  try {
    await newestOnBranch(client, target.repository, target.name, target.branch, target.pageSize)
  } finally {
    client.close()
  }
  return recordings
}

let recordings: Recording[] = []
let used = personalToken
if (snapshot === 'sboms') {
  recordings = await recordRefresh(personalToken)
} else if (snapshot === 'denied') {
  used = await tokenWithoutActions({ appId, privateKey })
  try {
    recordings = await recordRefresh(used)
  } finally {
    await revoke(used)
  }
} else if (snapshot === 'runs-sboms') {
  recordings = await recordRuns()
} else if (snapshot === 'position-sboms') {
  const recorded = parseRecordings(parse(await readFile(join(fixtures, fixture), 'utf8')))
  recordings = await recordRefresh(personalToken, (into) => positionRecorder(recorded, into))
} else if (snapshot === 'builds-fork') {
  // 41511315406 built 574d100; 43089112798 built 30507bb, the next own run.
  recordings = await recordPositions('TheAlgorithms/Python', 'master', [
    { runId: 41_511_315_406, sha: '574d100b7181956e9c8384552fd078165e4cc326' },
    { runId: 43_089_112_798, sha: '30507bbe41397065728167fb09aa820f9fce8dc7' },
  ])
} else if (snapshot === 'fork') {
  recordings = await recordList(
    (request) => new GitHub({ auth: 'token', personalAccessToken: personalToken }, request),
    { branch: 'master', name: 'mypy_primer_diffs', repository: 'python/mypy' },
  )
} else {
  recordings = await recordList(
    (request) => new GitHub({ appId, auth: 'app', privateKey }, request),
    { branch: 'main', name: SBOMS, pageSize: 5, repository },
  )
}

const sanitized: AnonymizedRecordings =
  snapshot === 'app-pages' ? anonymizeAppRecordings(recordings) : { recordings, replaced: [] }
const text = `${JSON.stringify(sanitized.recordings, null, 2)}\n`
const realAppValues =
  snapshot === 'app-pages'
    ? [...sanitized.replaced, ...(appId === String(RECORDED_APP.id) ? [] : [appId])]
    : []
const secrets = [
  personalToken,
  used,
  privateKey.trim(),
  'PRIVATE KEY',
  ...storage.values(),
  ...minted.values(),
  ...realAppValues,
]
if (secrets.some((secret) => text.includes(secret)) || /[?&]sig=/u.test(text)) {
  throw new Error(
    `${fixture} would contain a credential or real App metadata; nothing was written.`,
  )
}
await writeFile(join(fixtures, fixture), text)
process.stdout.write(`${fixture}: ${sanitized.recordings.length} exchanges\n`)
