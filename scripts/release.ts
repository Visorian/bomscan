/* Resolve the publisher's immutable inputs. Release Please owns versioning and changelog generation. */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { array, fields, number, optional, parse, string, timestamp } from '../shared/json.ts'

const RELEASE_TAG = /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/u
const SHA = /^[a-f0-9]{40}$/u
const CHECKSUM_LINE = /^(?<sha256>[a-f0-9]{64}) {2}(?<name>.+)$/u
const SECTION = /^## /mu
const NOTES_VERSION = /^\[(?<version>[\d.]+)\]\(/u

// Only these original annotated tag objects predate release PRs. Moving a tag or
// adding one to an old, manifest-free commit cannot grant a new exemption.
const LEGACY = new Map([
  ['v0.5.0', '6bc1aae23e72e401f59567f45fd17bff84935d1a'],
  ['v0.6.0', '8921424224ed1d53481e0da3b21b3f65badce17d'],
  ['v0.6.1', 'd2fc1d9685e81b9d9cfa9d4f0700cb3bff7dee78'],
  ['v0.7.0', 'fa6d6e8215ac50e2023c33a81443a624dd59ae2e'],
])

interface Selection {
  readonly sha: string
  readonly tag: string
  readonly tagObject: string | null
  readonly previousTag: string | null
  readonly isLatest: boolean
}

interface ReleasePlan extends Selection {
  readonly version: string
  readonly pullRequest: number | null
  readonly head: string | null
  readonly pending: boolean
}

function git(...args: readonly string[]): string {
  return execFileSync('git', args, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }).trim()
}

function api(repository: string, path: string, paginate = false): unknown {
  const args = ['api', `repos/${repository}/${path}`]
  if (paginate) {
    args.push('--paginate', '--slurp')
  }
  const json = parse(execFileSync('gh', args, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }))
  return paginate
    ? array(json).flatMap((page) =>
        Array.isArray(page) ? array(page) : array(fields(page).get('workflow_runs')),
      )
    : json
}

function compareTags(left: string, right: string): number {
  const a = left.slice(1).split('.')
  const b = right.slice(1).split('.')
  for (const [index, part] of a.entries()) {
    const other = b[index] ?? ''
    if (part !== other) {
      return part.length - other.length || part.localeCompare(other)
    }
  }
  return 0
}

function selectRelease(env: NodeJS.ProcessEnv): Selection {
  const retry = env['INPUT_RETRY_TAG'] ?? ''
  const tag = retry || `v${env['CANDIDATE_VERSION'] ?? ''}`
  if (!RELEASE_TAG.test(tag)) {
    throw new Error('Expected one pending release or an existing vX.Y.Z retry tag.')
  }
  const history = git('rev-list', '--first-parent', 'refs/remotes/origin/main').split('\n')
  const positions = new Map(history.map((sha, index) => [sha, index]))
  const tags = git(
    'for-each-ref',
    '--format=%(refname:strip=2) %(objectname) %(objecttype) %(*objectname)',
    'refs/tags',
  )
    .split('\n')
    .map((line) => {
      const [name = '', object = '', type, peeled] = line.split(' ')
      const sha = type === 'tag' ? (peeled ?? '') : object
      return { name, object, type, sha, index: positions.get(sha) }
    })
    .filter((entry) => RELEASE_TAG.test(entry.name))
  const existing = tags.find((entry) => entry.name === tag)
  if (retry && existing?.type !== 'tag') {
    throw new Error(`Retry requires the existing annotated tag ${tag}.`)
  }
  if (!retry && existing !== undefined) {
    throw new Error(`${tag} already exists. Select it with retry_tag.`)
  }
  if (LEGACY.has(tag) && existing?.object !== LEGACY.get(tag)) {
    throw new Error(`The original release tag ${tag} is missing or moved.`)
  }
  const sha = existing?.sha ?? env['CANDIDATE_SHA'] ?? ''
  const index = positions.get(sha)
  const dispatch = positions.get(env['GITHUB_SHA'] ?? '')
  if (index === undefined || dispatch === undefined || index < dispatch) {
    throw new Error('Expected a merge commit on main’s first-parent history at dispatch.')
  }
  let previousTag: string | null = null
  let previousIndex = history.length
  let isLatest = true
  for (const entry of tags) {
    if (entry.index === undefined || entry.name === tag) {
      continue
    }
    if (entry.index === index || (!retry && entry.index < index)) {
      throw new Error(`Target does not advance the last released commit (${entry.name}).`)
    }
    if (compareTags(entry.name, tag) >= 0) {
      if (!retry || entry.index > index) {
        throw new Error(`Version must be strictly greater than ${entry.name}.`)
      }
      isLatest = false
    }
    if (entry.index > index && entry.index < previousIndex) {
      previousIndex = entry.index
      previousTag = entry.name
    }
  }
  return { isLatest, previousTag, sha, tag, tagObject: existing?.object ?? null }
}

function changelog(sha: string, version: string): string {
  const manifest = fields(parse(git('show', `${sha}:.release-please-manifest.json`)))
  const text = git('show', `${sha}:version.txt`)
  const entry = git('show', `${sha}:CHANGELOG.md`).split(SECTION)[1] ?? ''
  const header = NOTES_VERSION.exec(entry)?.groups?.['version']
  const notes = entry.slice(entry.indexOf('\n') + 1).trim()
  if (
    manifest.size !== 1 ||
    manifest.get('.') !== version ||
    text !== version ||
    header !== version ||
    !entry.includes('\n') ||
    notes === ''
  ) {
    throw new Error(
      'Release version, root manifest, version.txt and latest changelog entry must agree.',
    )
  }
  return notes
}

function hasWriteAccess(repository: string, login: string): boolean {
  const access = fields(api(repository, `collaborators/${encodeURIComponent(login)}/permission`))
  return ['admin', 'maintain', 'write'].includes(string(access.get('permission')))
}

function checkApproval(repository: string, pr: number, head: string, sha: string): void {
  // The commit's list of PRs omits merged_by. Check the full PR before trusting the actor.
  const pull = fields(api(repository, `pulls/${pr}`))
  if (
    pull.get('number') !== pr ||
    pull.get('merged') !== true ||
    pull.get('merge_commit_sha') !== sha ||
    fields(pull.get('head')).get('sha') !== head
  ) {
    throw new Error(`Merge of #${pr} does not match the selected release.`)
  }
  const actor = optional(pull.get('merged_by'), fields)
  if (actor?.get('type') === 'User' && hasWriteAccess(repository, string(actor.get('login')))) {
    return
  }

  // Reviews are chronological. A comment does not revoke an approval, but a dismissal
  // or a later request for changes by that reviewer does.
  const merged = timestamp(pull.get('merged_at'))
  const reviews = array(api(repository, `pulls/${pr}/reviews?per_page=100`, true))
  const approvals = new Set<string>()
  for (const review of reviews.map((item) => fields(item))) {
    const state = review.get('state')
    const user = review.get('user')
    if (user === null || user === undefined || state === 'COMMENTED' || state === 'PENDING') {
      continue
    }
    const reviewer = fields(user)
    const login = string(reviewer.get('login'))
    approvals.delete(login)
    if (
      reviewer.get('type') === 'User' &&
      state === 'APPROVED' &&
      review.get('commit_id') === head &&
      timestamp(review.get('submitted_at')) <= merged
    ) {
      approvals.add(login)
    }
  }
  for (const login of approvals) {
    if (hasWriteAccess(repository, login)) {
      return
    }
  }
  throw new Error(`No valid maintainer approval for the final revision of #${pr}.`)
}

function verifyPullRequest(repository: string, selection: Selection, env: NodeJS.ProcessEnv) {
  const { tag, sha, tagObject } = selection
  if (LEGACY.has(tag)) {
    return { head: null, pending: false, pullRequest: null }
  }
  // Also bind retries to the PR that introduced this commit, independently of
  // any newer release that happens to carry the pending label.
  const pulls = array(api(repository, `commits/${sha}/pulls?per_page=100`, true))
  const matches = pulls
    .map((item) => fields(item))
    .filter((pull) => {
      const head = fields(pull.get('head'))
      const base = fields(pull.get('base'))
      return (
        typeof pull.get('merged_at') === 'string' &&
        pull.get('merge_commit_sha') === sha &&
        base.get('ref') === 'main' &&
        fields(base.get('repo')).get('full_name') === repository &&
        head.get('ref') === env['RELEASE_BRANCH'] &&
        head.get('repo') !== null &&
        fields(head.get('repo')).get('full_name') === repository &&
        fields(pull.get('user')).get('login') === env['RELEASE_AUTHOR'] &&
        pull.get('title') === `chore(release): release ${tag}`
      )
    })
  const [pull] = matches
  if (matches.length !== 1 || pull === undefined) {
    throw new Error('Expected exactly one matching merged Release Please PR.')
  }
  const pullRequest = number(pull.get('number'))
  const head = string(fields(pull.get('head')).get('sha'))
  const labels = new Set(array(pull.get('labels')).map((label) => fields(label).get('name')))
  const pending = labels.has('autorelease: pending')
  if (
    !SHA.test(head) ||
    (tagObject === null && (!pending || String(pullRequest) !== env['CANDIDATE_PR'])) ||
    (!pending && !labels.has('autorelease: tagged'))
  ) {
    throw new Error('Release PR number, revision or labels do not match the candidate.')
  }
  checkApproval(repository, pullRequest, head, sha)
  return { head, pending, pullRequest }
}

const WORKFLOWS = new Map([
  ['CI', '.github/workflows/ci.yml'],
  ['Engine', '.github/workflows/engine.yml'],
  ['Image artifacts', '.github/workflows/image-artifacts.yml'],
])

const CI_POLL_SECONDS = 15

// Says which run is still missing or unfinished. A run that did not succeed throws at once.
function unfinishedRun(repository: string, sha: string): string | null {
  const runs = array(
    api(repository, `actions/runs?head_sha=${sha}&event=push&branch=main&per_page=100`, true),
  )
  const latest = new Map<string, ReadonlyMap<string, unknown>>()
  for (const run of runs.map((item) => fields(item))) {
    const name = string(run.get('name'))
    if (
      run.get('head_sha') !== sha ||
      run.get('head_branch') !== 'main' ||
      run.get('event') !== 'push' ||
      !WORKFLOWS.has(name) ||
      WORKFLOWS.get(name) !== run.get('path')
    ) {
      continue
    }
    const last = latest.get(name)
    if (
      last === undefined ||
      number(run.get('id')) > number(last.get('id')) ||
      (run.get('id') === last.get('id') &&
        number(run.get('run_attempt')) > number(last.get('run_attempt')))
    ) {
      latest.set(name, run)
    }
  }
  let unfinished = latest.has('CI') ? null : `Missing CI push run on main for ${sha}.`
  for (const [name, run] of latest) {
    const message = `${name} run ${number(run.get('id'))} must complete successfully at ${sha}.`
    if (run.get('status') !== 'completed') {
      unfinished ??= message
    } else if (run.get('conclusion') !== 'success') {
      throw new Error(message)
    }
  }
  return unfinished
}

// One push creates all its runs together, so by the time CI succeeds, the conditional workflows
// are listed too.
function verifyRuns(repository: string, sha: string, waitSeconds: number): void {
  const deadline = Date.now() + waitSeconds * 1000
  for (;;) {
    const unfinished = unfinishedRun(repository, sha)
    if (unfinished === null) {
      return
    }
    if (Date.now() < deadline) {
      process.stderr.write(`${unfinished} Checking again in ${CI_POLL_SECONDS} seconds.\n`)
      execFileSync('sleep', [String(CI_POLL_SECONDS)])
    } else {
      throw new Error(unfinished)
    }
  }
}

function planRelease(repository: string, env: NodeJS.ProcessEnv): ReleasePlan {
  const selection = selectRelease(env)
  const version = selection.tag.slice(1)
  if (!LEGACY.has(selection.tag)) {
    changelog(selection.sha, version)
  }
  const pull = verifyPullRequest(repository, selection, env)
  verifyRuns(repository, selection.sha, Number(env['CI_WAIT_SECONDS'] ?? 0))
  return { ...selection, ...pull, version }
}

function releaseNotes(
  repository: string,
  plan: ReadonlyMap<string, unknown>,
  checksums: string,
): string {
  const tag = string(plan.get('tag'))
  const sha = string(plan.get('sha'))
  if (!SHA.test(sha) || !RELEASE_TAG.test(tag)) {
    throw new Error('Invalid release plan.')
  }
  const lines = [`## ${tag}`, '']
  if (!LEGACY.has(tag)) {
    lines.push(changelog(sha, tag.slice(1)), '')
  }
  lines.push('### Assets', '', '| Asset | SHA-256 |', '| --- | --- |')
  for (const line of checksums.trim().split('\n')) {
    const entry = CHECKSUM_LINE.exec(line)?.groups
    if (entry === undefined) {
      throw new Error('Invalid SHA256SUMS entry.')
    }
    lines.push(`| \`${entry['name']}\` | \`${entry['sha256']}\` |`)
  }
  const previous = plan.get('previousTag')
  if (typeof previous === 'string') {
    lines.push(
      '',
      `**Full Changelog**: https://github.com/${repository}/compare/${previous}...${tag}`,
    )
  }
  return lines.join('\n')
}

if (import.meta.main) {
  try {
    const repository = process.env['GITHUB_REPOSITORY'] ?? 'Visorian/bomscan'
    const [command, ...args] = process.argv.slice(2)
    if (command === 'plan' && args.length === 0) {
      process.stdout.write(JSON.stringify(planRelease(repository, process.env)))
    } else if (command === 'notes' && args.length === 0) {
      const dir = process.env['ASSETS_DIR'] ?? '.'
      const plan = fields(parse(readFileSync(join(dir, 'plan.json'), 'utf8')))
      process.stdout.write(
        `${releaseNotes(repository, plan, readFileSync(join(dir, 'SHA256SUMS'), 'utf8'))}\n`,
      )
    } else {
      throw new Error('Usage: bun scripts/release.ts <plan|notes>')
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
  }
}
