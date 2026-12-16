/*
 * Minimal release planner, workflow-run verifier, and Markdown release-notes renderer for bomscan.
 * Operates on a single-branch `main` first-parent history with strict SemVer (`vX.Y.Z`) tags.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

import { array, fields, number, parse, string } from '../shared/json.ts'

const SEMVER = /^(?<major>0|[1-9]\d*)\.(?<minor>0|[1-9]\d*)\.(?<patch>0|[1-9]\d*)$/u
const RELEASE_TAG = /^v(?<version>(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/u
const CONVENTIONAL_SUBJECT =
  /^(?<type>[a-z]+)(?:\((?<scope>[^)]+)\))?(?<breaking>!)?:\s*(?<description>.+)$/u
const PR_SUFFIX = /\s*\(#(?<number>\d+)\)\s*$/u
const BREAKING_FOOTER = /^BREAKING[ -]CHANGE:/mu
const CHECKSUM_LINE = /^(?<sha256>[a-f0-9]{64})\s+\*?(?<name>.+)$/u
const SHORT_SHA_LEN = 7
const RECORD_SEPARATOR = '\u001E'
const FIELD_SEPARATOR = '\u001F'
const LEADING_NEWLINES = /^\n+/u
const LABEL_COLLATOR = new Intl.Collator('en')
const INITIAL_VERSION = '0.1.0'
const REQUIRED_WORKFLOW = 'CI'
const CONDITIONAL_WORKFLOWS: readonly string[] = ['Engine', 'Image artifacts']

interface SemVer {
  readonly major: number
  readonly minor: number
  readonly patch: number
}

interface ReleaseCommit {
  readonly sha: string
  readonly shortSha: string
  readonly subject: string
  readonly type: string | null
  readonly scope: string | null
  readonly description: string
  readonly breaking: boolean
  readonly prNumber: number | null
}

type BumpKind = 'initial' | 'major' | 'minor' | 'patch' | 'explicit' | 'resume'

interface ReleasePlan {
  readonly version: string
  readonly tag: string
  readonly sha: string
  readonly shortSha: string
  readonly previousTag: string | null
  readonly previousSha: string | null
  readonly alreadyTagged: boolean
  readonly isLatest: boolean
  readonly bump: BumpKind
  readonly commitCount: number
  readonly commits: readonly ReleaseCommit[]
}

interface PlanOptions {
  readonly cwd?: string
  readonly mainRef?: string
  readonly targetSha?: string
  readonly requestedVersion?: string
}

interface ChecksumEntry {
  readonly file: string
  readonly sha256: string
}

interface NotesOptions {
  readonly repository: string
  readonly checksums?: readonly ChecksumEntry[]
}

interface WorkflowRunSummary {
  readonly id: number
  readonly name: string
  readonly status: string
  readonly conclusion: string | null
  readonly runAttempt: number
  readonly htmlUrl: string | null
}

interface WorkflowVerificationResult {
  readonly ok: boolean
  readonly verified: readonly {
    readonly name: string
    readonly runId: number
    readonly runAttempt: number
    readonly htmlUrl: string | null
  }[]
  readonly errors: readonly string[]
}

function parseSemVer(raw: string): SemVer | null {
  const match = SEMVER.exec(raw)
  if (match?.groups === undefined) {
    return null
  }
  return {
    major: Number(match.groups['major']),
    minor: Number(match.groups['minor']),
    patch: Number(match.groups['patch']),
  }
}

function compareSemVer(left: string, right: string): number {
  const a = parseSemVer(left)
  const b = parseSemVer(right)
  if (a === null || b === null) {
    throw new Error(`Invalid SemVer comparison: "${left}" vs "${right}".`)
  }
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch
}

function git(cwd: string, args: readonly string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 })
}

function parseCommitRecord(sha: string, subject: string, body: string): ReleaseCommit {
  const trimmedSubject = subject.trim()
  const prMatch = PR_SUFFIX.exec(trimmedSubject)
  const prNumber =
    prMatch?.groups?.['number'] === undefined ? null : Number(prMatch.groups['number'])
  const subjectWithoutPr = trimmedSubject.replace(PR_SUFFIX, '').trim()
  const conv = CONVENTIONAL_SUBJECT.exec(subjectWithoutPr)
  const type = conv?.groups?.['type'] ?? null
  const scope = conv?.groups?.['scope'] ?? null
  const description = conv?.groups?.['description']?.trim() ?? subjectWithoutPr
  const breaking = conv?.groups?.['breaking'] === '!' || BREAKING_FOOTER.test(body)
  return {
    breaking,
    description,
    prNumber,
    scope,
    sha,
    shortSha: sha.slice(0, SHORT_SHA_LEN),
    subject: trimmedSubject,
    type,
  }
}

function readFirstParentCommits(cwd: string, range: string): ReleaseCommit[] {
  const format = `%H${FIELD_SEPARATOR}%s${FIELD_SEPARATOR}%b${RECORD_SEPARATOR}`
  const raw = git(cwd, ['log', '--first-parent', `--format=${format}`, range])
  const records = raw
    .split(RECORD_SEPARATOR)
    .map((entry) => entry.replace(LEADING_NEWLINES, ''))
    .filter((entry) => entry.trim() !== '')
  return records.map((record) => {
    const [sha = '', subject = '', body = ''] = record.split(FIELD_SEPARATOR)
    return parseCommitRecord(sha.trim(), subject, body)
  })
}

interface TagEntry {
  readonly tag: string
  readonly version: string
  readonly commitSha: string
}

function listReleaseTags(cwd: string): TagEntry[] {
  const raw = git(cwd, [
    'for-each-ref',
    'refs/tags',
    '--format=%(refname:short)%09%(objecttype)%09%(objectname)%09%(*objectname)',
  ])
  const entries: TagEntry[] = []
  for (const line of raw.split('\n')) {
    if (line.trim() === '') {
      continue
    }
    const [tag = '', objectType = '', objectName = '', peeled = ''] = line.split('\t')
    const match = RELEASE_TAG.exec(tag)
    if (match?.groups?.['version'] === undefined) {
      continue
    }
    const commitSha = objectType === 'tag' ? peeled : objectName
    if (commitSha !== '') {
      entries.push({ commitSha, tag, version: match.groups['version'] })
    }
  }
  return entries
}

function computeNextVersion(
  previousVersion: string | null,
  commits: readonly ReleaseCommit[],
): { readonly version: string; readonly bump: 'initial' | 'major' | 'minor' | 'patch' } {
  if (previousVersion === null) {
    return { bump: 'initial', version: INITIAL_VERSION }
  }
  const prev = parseSemVer(previousVersion)
  if (prev === null) {
    throw new Error(`Invalid previous release version: ${previousVersion}`)
  }
  if (commits.some((commit) => commit.breaking)) {
    return { bump: 'major', version: `${prev.major + 1}.0.0` }
  }
  if (commits.some((commit) => commit.type === 'feat')) {
    return { bump: 'minor', version: `${prev.major}.${prev.minor + 1}.0` }
  }
  return { bump: 'patch', version: `${prev.major}.${prev.minor}.${prev.patch + 1}` }
}

/** Plans a release along `main`'s first-parent history, validating tags, order, and SemVer rules. */
function planRelease(options: PlanOptions = {}): ReleasePlan {
  const cwd = options.cwd ?? process.cwd()
  const mainRef = options.mainRef ?? 'refs/heads/main'
  const requested = options.requestedVersion?.trim() ?? ''

  if (requested !== '' && parseSemVer(requested) === null) {
    throw new Error(
      `Invalid requested version "${requested}": expected strict SemVer X.Y.Z without a leading "v".`,
    )
  }

  let mainSha: string
  try {
    mainSha = git(cwd, ['rev-parse', '--verify', `${mainRef}^{commit}`]).trim()
  } catch {
    throw new Error(`Main branch ref "${mainRef}" could not be resolved to a commit.`)
  }

  const targetRef = options.targetSha?.trim() ?? ''
  let targetSha: string
  if (targetRef === '') {
    targetSha = mainSha
  } else {
    try {
      targetSha = git(cwd, ['rev-parse', '--verify', `${targetRef}^{commit}`]).trim()
    } catch {
      throw new Error(`Target commit "${targetRef}" could not be resolved.`)
    }
  }

  const firstParentList = git(cwd, ['rev-list', '--first-parent', mainRef])
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
  const mainIndex = new Map<string, number>()
  for (const [index, sha] of firstParentList.entries()) {
    mainIndex.set(sha, index)
  }
  const targetIdx = mainIndex.get(targetSha)
  if (targetIdx === undefined) {
    throw new Error(
      `Target commit ${targetSha.slice(0, SHORT_SHA_LEN)} is not on ${mainRef}'s first-parent history.`,
    )
  }

  const allTags = listReleaseTags(cwd)
  const tagByName = new Map<string, TagEntry>(allTags.map((entry) => [entry.tag, entry]))
  const mainTags = allTags
    .flatMap((entry) => {
      const index = mainIndex.get(entry.commitSha)
      return index === undefined ? [] : [{ ...entry, index }]
    })
    .toSorted(
      (left, right) => left.index - right.index || compareSemVer(right.version, left.version),
    )

  const highestMainTag =
    mainTags.length === 0
      ? null
      : mainTags.reduce((best, current) =>
          compareSemVer(current.version, best.version) > 0 ? current : best,
        )

  const tagsOnTarget = mainTags.filter((entry) => entry.commitSha === targetSha)

  // Case 1: target commit already carries a vX.Y.Z tag (idempotent resume).
  if (tagsOnTarget.length > 0) {
    let chosen: (typeof mainTags)[number] | undefined
    if (requested !== '') {
      const requestedTagName = `v${requested}`
      const existingAnywhere = tagByName.get(requestedTagName)
      if (existingAnywhere !== undefined && existingAnywhere.commitSha !== targetSha) {
        throw new Error(
          `Tag ${requestedTagName} already points to ${existingAnywhere.commitSha.slice(0, SHORT_SHA_LEN)}, not ${targetSha.slice(0, SHORT_SHA_LEN)}.`,
        )
      }
      chosen = tagsOnTarget.find((entry) => entry.version === requested)
      if (chosen === undefined) {
        throw new Error(
          `Target commit ${targetSha.slice(0, SHORT_SHA_LEN)} is already tagged as ${tagsOnTarget.map((entry) => entry.tag).join(', ')}, not ${requestedTagName}.`,
        )
      }
    } else if (tagsOnTarget.length === 1) {
      ;[chosen] = tagsOnTarget
    } else {
      throw new Error(
        `Target commit ${targetSha.slice(0, SHORT_SHA_LEN)} has multiple release tags (${tagsOnTarget.map((entry) => entry.tag).join(', ')}); pass an explicit --version to resume one.`,
      )
    }
    if (chosen === undefined) {
      throw new Error('Could not select existing release tag.')
    }
    const previous = mainTags.find((entry) => entry.index > targetIdx) ?? null
    const range = previous === null ? targetSha : `${previous.commitSha}..${targetSha}`
    const commits = readFirstParentCommits(cwd, range)
    const isLatest =
      highestMainTag === null || compareSemVer(chosen.version, highestMainTag.version) >= 0
    return {
      alreadyTagged: true,
      bump: 'resume',
      commitCount: commits.length,
      commits,
      isLatest,
      previousSha: previous?.commitSha ?? null,
      previousTag: previous?.tag ?? null,
      sha: targetSha,
      shortSha: targetSha.slice(0, SHORT_SHA_LEN),
      tag: chosen.tag,
      version: chosen.version,
    }
  }

  // Case 2: untagged target commit — must strictly advance the last released commit on main.
  const latestTaggedOnMain = mainTags[0] ?? null
  if (latestTaggedOnMain !== null && targetIdx >= latestTaggedOnMain.index) {
    throw new Error(
      `Target commit ${targetSha.slice(0, SHORT_SHA_LEN)} does not advance the last released commit (${latestTaggedOnMain.tag} at ${latestTaggedOnMain.commitSha.slice(0, SHORT_SHA_LEN)}).`,
    )
  }

  const range =
    latestTaggedOnMain === null ? targetSha : `${latestTaggedOnMain.commitSha}..${targetSha}`
  const commits = readFirstParentCommits(cwd, range)
  if (commits.length === 0) {
    throw new Error(`No new commits between ${latestTaggedOnMain?.tag ?? 'root'} and ${targetSha}.`)
  }

  let version: string
  let bump: BumpKind
  if (requested === '') {
    const computed = computeNextVersion(highestMainTag?.version ?? null, commits)
    version = computed.version
    bump = computed.bump
  } else {
    if (highestMainTag !== null && compareSemVer(requested, highestMainTag.version) <= 0) {
      throw new Error(
        `Requested version ${requested} must be strictly greater than existing release ${highestMainTag.version}.`,
      )
    }
    version = requested
    bump = 'explicit'
  }

  const tag = `v${version}`
  const conflict = tagByName.get(tag)
  if (conflict !== undefined && conflict.commitSha !== targetSha) {
    throw new Error(
      `Tag ${tag} already exists and points to ${conflict.commitSha.slice(0, SHORT_SHA_LEN)}, not ${targetSha.slice(0, SHORT_SHA_LEN)}.`,
    )
  }

  return {
    alreadyTagged: false,
    bump,
    commitCount: commits.length,
    commits,
    isLatest: true,
    previousSha: latestTaggedOnMain?.commitSha ?? null,
    previousTag: latestTaggedOnMain?.tag ?? null,
    sha: targetSha,
    shortSha: targetSha.slice(0, SHORT_SHA_LEN),
    tag,
    version,
  }
}

function parseChecksums(text: string): ChecksumEntry[] {
  const entries: ChecksumEntry[] = []
  for (const line of text.split('\n')) {
    const trimmed = line.trim()
    if (trimmed === '') {
      continue
    }
    const match = CHECKSUM_LINE.exec(trimmed)
    if (match?.groups?.['sha256'] === undefined || match.groups['name'] === undefined) {
      throw new Error(`Invalid SHA256SUMS line: "${trimmed}"`)
    }
    entries.push({ file: match.groups['name'].trim(), sha256: match.groups['sha256'] })
  }
  return entries
}

function formatCommitBullet(commit: ReleaseCommit, repository: string): string {
  const prefix = commit.scope === null ? '' : `**${commit.scope}**: `
  const prLink =
    commit.prNumber === null
      ? ''
      : ` ([#${commit.prNumber}](https://github.com/${repository}/pull/${commit.prNumber}))`
  return `- ${prefix}${commit.description}${prLink} (\`${commit.shortSha}\`)`
}

/** Renders structured Markdown release notes with categorized commits, asset checksums, and compare URL. */
function renderReleaseNotes(plan: ReleasePlan, options: NotesOptions): string {
  const lines: string[] = [`## ${plan.tag}`, '']
  const breaking = plan.commits.filter((commit) => commit.breaking)
  const breakingShas = new Set(breaking.map((commit) => commit.sha))
  const nonBreaking = plan.commits.filter((commit) => !breakingShas.has(commit.sha))
  const features = nonBreaking.filter((commit) => commit.type === 'feat')
  const fixes = nonBreaking.filter((commit) => commit.type === 'fix')
  const perf = nonBreaking.filter((commit) => commit.type === 'perf')
  const reverts = nonBreaking.filter((commit) => commit.type === 'revert')
  const listedTypes = new Set(['feat', 'fix', 'perf', 'revert'])
  const others = nonBreaking.filter(
    (commit) => commit.type === null || !listedTypes.has(commit.type),
  )

  const sections: readonly (readonly [string, readonly ReleaseCommit[]])[] = [
    ['Breaking Changes', breaking],
    ['Features', features],
    ['Fixes', fixes],
    ['Performance', perf],
    ['Reverts', reverts],
  ]

  let hasCategorized = false
  for (const [heading, items] of sections) {
    if (items.length === 0) {
      continue
    }
    hasCategorized = true
    lines.push(`### ${heading}`, '')
    for (const commit of items) {
      lines.push(formatCommitBullet(commit, options.repository))
    }
    lines.push('')
  }

  if (others.length > 0) {
    const counts = new Map<string, number>()
    for (const commit of others) {
      const label = commit.type ?? 'other'
      counts.set(label, (counts.get(label) ?? 0) + 1)
    }
    const summary = [...counts.entries()]
      .toSorted(([left], [right]) => LABEL_COLLATOR.compare(left, right))
      .map(([label, count]) => `${count} ${label}`)
      .join(', ')
    lines.push(`Other changes: ${summary}.`, '')
  } else if (!hasCategorized) {
    lines.push('No user-facing changes recorded.', '')
  }

  const checksums = options.checksums ?? []
  if (checksums.length > 0) {
    lines.push('### Assets', '', '| Asset | SHA-256 |', '| --- | --- |')
    for (const entry of checksums) {
      lines.push(`| \`${entry.file}\` | \`${entry.sha256}\` |`)
    }
    lines.push('')
  }

  if (plan.previousTag !== null) {
    lines.push(
      `**Full Changelog**: https://github.com/${options.repository}/compare/${plan.previousTag}...${plan.tag}`,
      '',
    )
  }

  return lines.join('\n')
}

/**
 * Evaluates GitHub Actions `push` runs on `main` for a target commit SHA.
 * Requires a completed `success` run for `CI` (latest attempt), and requires `success` for
 * `Engine` and `Image artifacts` whenever a run for them exists at that SHA.
 */
function evaluateWorkflowRuns(runs: readonly WorkflowRunSummary[]): WorkflowVerificationResult {
  const latestByName = new Map<string, WorkflowRunSummary>()
  for (const run of runs) {
    const existing = latestByName.get(run.name)
    if (
      existing === undefined ||
      run.id > existing.id ||
      (run.id === existing.id && run.runAttempt > existing.runAttempt)
    ) {
      latestByName.set(run.name, run)
    }
  }

  const errors: string[] = []
  const verified: {
    readonly name: string
    readonly runId: number
    readonly runAttempt: number
    readonly htmlUrl: string | null
  }[] = []

  const checkWorkflow = (name: string, required: boolean): void => {
    const run = latestByName.get(name)
    if (run === undefined) {
      if (required) {
        errors.push(`Required workflow "${name}" has no push run on main for this commit.`)
      }
      return
    }
    if (run.status !== 'completed') {
      errors.push(
        `Workflow "${name}" run #${run.id} (attempt ${run.runAttempt}) is not completed (status: ${run.status}).`,
      )
      return
    }
    if (run.conclusion !== 'success') {
      errors.push(
        `Workflow "${name}" run #${run.id} (attempt ${run.runAttempt}) did not succeed (conclusion: ${run.conclusion ?? 'none'}).`,
      )
      return
    }
    verified.push({
      htmlUrl: run.htmlUrl,
      name,
      runAttempt: run.runAttempt,
      runId: run.id,
    })
  }

  checkWorkflow(REQUIRED_WORKFLOW, true)
  for (const name of CONDITIONAL_WORKFLOWS) {
    checkWorkflow(name, false)
  }

  return { errors, ok: errors.length === 0, verified }
}

function parseWorkflowRunsJson(raw: unknown): WorkflowRunSummary[] {
  const entries = Array.isArray(raw) ? raw : array(fields(raw).get('workflow_runs'))
  return entries.map((entry): WorkflowRunSummary => {
    const data = fields(entry)
    const conclusion = data.get('conclusion')
    const htmlUrl = data.get('html_url')
    const attempt = data.get('run_attempt')
    return {
      conclusion: typeof conclusion === 'string' ? conclusion : null,
      htmlUrl: typeof htmlUrl === 'string' ? htmlUrl : null,
      id: number(data.get('id')),
      name: string(data.get('name')),
      runAttempt: typeof attempt === 'number' ? attempt : 1,
      status: string(data.get('status')),
    }
  })
}

function parsePlanJson(raw: unknown): ReleasePlan {
  const data = fields(raw)
  const previousTag = data.get('previousTag')
  const previousSha = data.get('previousSha')
  const bumpValue = string(data.get('bump'))
  let bump: BumpKind = 'patch'
  if (
    bumpValue === 'initial' ||
    bumpValue === 'major' ||
    bumpValue === 'minor' ||
    bumpValue === 'patch' ||
    bumpValue === 'explicit' ||
    bumpValue === 'resume'
  ) {
    bump = bumpValue
  }
  const commits = array(data.get('commits')).map((entry): ReleaseCommit => {
    const item = fields(entry)
    const type = item.get('type')
    const scope = item.get('scope')
    const prNumber = item.get('prNumber')
    return {
      breaking: item.get('breaking') === true,
      description: string(item.get('description')),
      prNumber: typeof prNumber === 'number' ? prNumber : null,
      scope: typeof scope === 'string' ? scope : null,
      sha: string(item.get('sha')),
      shortSha: string(item.get('shortSha')),
      subject: string(item.get('subject')),
      type: typeof type === 'string' ? type : null,
    }
  })
  return {
    alreadyTagged: data.get('alreadyTagged') === true,
    bump,
    commitCount: number(data.get('commitCount')),
    commits,
    isLatest: data.get('isLatest') === true,
    previousSha: typeof previousSha === 'string' ? previousSha : null,
    previousTag: typeof previousTag === 'string' ? previousTag : null,
    sha: string(data.get('sha')),
    shortSha: string(data.get('shortSha')),
    tag: string(data.get('tag')),
    version: string(data.get('version')),
  }
}

function readFlag(args: readonly string[], flag: string): string | undefined {
  const index = args.indexOf(flag)
  if (index === -1) {
    return undefined
  }
  const value = args[index + 1]
  if (value === undefined) {
    throw new Error(`${flag} requires a value.`)
  }
  return value
}

function runCli(args: readonly string[]): number {
  const [command] = args
  if (command === 'plan') {
    const mainRef = readFlag(args, '--main-ref')
    const targetSha = readFlag(args, '--sha')
    const requestedVersion = readFlag(args, '--version')
    const cwd = readFlag(args, '--cwd')
    const plan = planRelease({
      ...(cwd === undefined ? {} : { cwd }),
      ...(mainRef === undefined ? {} : { mainRef }),
      ...(requestedVersion === undefined ? {} : { requestedVersion }),
      ...(targetSha === undefined ? {} : { targetSha }),
    })
    process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`)
    return 0
  }
  if (command === 'notes') {
    const planPath = readFlag(args, '--plan')
    const repository = readFlag(args, '--repo') ?? 'Visorian/bomscan'
    const checksumsPath = readFlag(args, '--checksums')
    if (planPath === undefined) {
      throw new Error('notes requires --plan <path>.')
    }
    const plan = parsePlanJson(parse(readFileSync(planPath, 'utf8')))
    const checksums =
      checksumsPath === undefined ? [] : parseChecksums(readFileSync(checksumsPath, 'utf8'))
    process.stdout.write(renderReleaseNotes(plan, { checksums, repository }))
    return 0
  }
  if (command === 'verify-runs') {
    const runsPath = readFlag(args, '--runs')
    const rawText =
      runsPath === undefined ? readFileSync(0, 'utf8') : readFileSync(runsPath, 'utf8')
    const result = evaluateWorkflowRuns(parseWorkflowRunsJson(parse(rawText)))
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    return result.ok ? 0 : 1
  }
  process.stderr.write('Usage: bun scripts/release.ts <plan|notes|verify-runs> [options]\n')
  return 2
}

if (import.meta.main) {
  try {
    process.exitCode = runCli(process.argv.slice(2))
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
  }
}

export {
  compareSemVer,
  evaluateWorkflowRuns,
  parseChecksums,
  parseSemVer,
  parseWorkflowRunsJson,
  planRelease,
  renderReleaseNotes,
}
export type {
  BumpKind,
  ChecksumEntry,
  NotesOptions,
  PlanOptions,
  ReleaseCommit,
  ReleasePlan,
  WorkflowRunSummary,
  WorkflowVerificationResult,
}
