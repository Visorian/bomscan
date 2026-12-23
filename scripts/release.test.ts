import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { parse } from '../shared/json.ts'

const script = fileURLToPath(new URL('release.sh', import.meta.url))
const root = fileURLToPath(new URL('..', import.meta.url))
const recipe = fileURLToPath(new URL('engine-archives.sh', import.meta.url))
const pins = 'actions/image-sbom/engine.sha256'
const CHECKSUM = /^\w+/u
const PUBLICATION = /release (?:create|edit|upload)|--method/u
const repository = 'Visorian/bomscan'
const branch = 'release-please--branches--main'
const author = 'bomscan-release[bot]'
const head = 'a'.repeat(40)
const tag = 'v0.8.0'
const timeout = 60_000
let dir: string
let origin: string
let work: string
let merge: string
let previous: string

function git(...args: readonly string[]): string {
  return execFileSync('git', args, { cwd: work, encoding: 'utf8' }).trim()
}

function commit(message: string): string {
  git('add', '.')
  git('commit', '-qm', message)
  return git('rev-parse', 'HEAD')
}

function pull() {
  const repo = { full_name: repository }
  return {
    base: { ref: 'main', repo },
    head: { ref: branch, repo, sha: head },
    labels: [{ name: 'autorelease: pending' }],
    merge_commit_sha: merge,
    merged_at: '2026-12-20T13:00:00Z',
    number: 47,
    title: 'chore(release): release v0.8.0',
    user: { login: author },
  }
}

const approval = {
  commit_id: head,
  state: 'APPROVED',
  submitted_at: '2026-12-20T12:00:00Z',
  user: { login: 'maintainer', type: 'User' },
}

function ci() {
  return {
    conclusion: 'success',
    event: 'push',
    head_branch: 'main',
    head_sha: merge,
    id: 100,
    name: 'CI',
    path: '.github/workflows/ci.yml',
    run_attempt: 1,
    status: 'completed',
  }
}

function fixture(name: string, value: unknown): void {
  writeFileSync(join(dir, name), JSON.stringify(value))
}

function read(name: string): string {
  return readFileSync(join(dir, name), 'utf8')
}

function release(command: string, env: Record<string, string> = {}, ...args: string[]) {
  writeFileSync(join(dir, 'output'), '')
  const result = spawnSync('bash', [script, command, ...args], {
    cwd: work,
    encoding: 'utf8',
    env: {
      ASSETS_DIR: join(dir, 'assets'),
      CANDIDATE_PR: '47',
      CANDIDATE_SHA: merge,
      CANDIDATE_VERSION: '0.8.0',
      GITHUB_OUTPUT: join(dir, 'output'),
      GITHUB_REF: 'refs/heads/main',
      GITHUB_REPOSITORY: repository,
      GITHUB_SHA: merge,
      HOME: dir,
      MERGE: merge,
      OUT_DIR: join(dir, 'assets'),
      PATH: `${dir}:${process.env['PATH'] ?? ''}`,
      RELEASE_AUTHOR: author,
      RELEASE_BRANCH: branch,
      RELEASE_REPO_DIR: work,
      STATE: dir,
      ...env,
    },
  })
  return { ...result, output: read('output') }
}

function successful(command: string, env: Record<string, string> = {}) {
  const result = release(command, env)
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || 'Release failed')
  }
  return new Map(
    result.output
      .trim()
      .split('\n')
      .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
  )
}

function bundle(retry = '') {
  const inputs = { INPUT_RETRY_TAG: retry }
  const plan = successful('verify', inputs).get('plan') ?? ''
  const build = successful('build', { RELEASE_PLAN: plan })
  return {
    ...inputs,
    INPUT_DRY_RUN: 'false',
    RELEASE_PLAN: plan,
    SUMS_SHA256: build.get('sums_sha256') ?? '',
  }
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'bomscan-release-'))
  work = join(dir, 'work')
  origin = join(dir, 'origin.git')
  mkdirSync(work)
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Fixture')
  git('config', 'user.email', 'fixture@example.com')
  git('config', 'commit.gpgSign', 'false')
  git('config', 'tag.gpgSign', 'false')
  git('config', 'tag.forceSignAnnotated', 'false')
  git('init', '--bare', '-q', '-b', 'main', origin)
  git('remote', 'add', 'origin', origin)
  mkdirSync(join(work, 'engine'))
  mkdirSync(join(work, 'actions/image-sbom'), { recursive: true })
  writeFileSync(join(work, 'engine/go.mod'), 'module fixture\n\ngo 1.27.4\n\ntoolchain go1.27.5\n')
  previous = commit('feat: previous release')
  git('tag', 'v0.7.1')
  writeFileSync(join(work, 'version.txt'), '0.8.0\n')
  writeFileSync(join(work, '.release-please-manifest.json'), '{"." : "0.8.0"}')
  writeFileSync(
    join(work, 'CHANGELOG.md'),
    '# Changelog\n\n## [0.8.0](url) (2026-12-20)\n\n### Features\n\n* Reviewed entry\n\n## [0.7.1](old)\n\nPrevious entry\n',
  )
  copyFileSync(new URL('fixtures/release-gh.sh', import.meta.url), join(dir, 'gh'))
  chmodSync(join(dir, 'gh'), 0o755)
  // Exercise the real two-architecture packaging path without compiling Go in the unit suite.
  writeFileSync(
    join(dir, 'go'),
    `#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == -C && "$3" == build && "$*" == *"main.version=0.8.0 "* ]]
[[ "$GOOS/$GOARCH" =~ ^(linux/(amd64|arm64)|wasip1/wasm)$ ]]
[[ "$(cat "$2/../version.txt")" == 0.8.0 && "$CGO_ENABLED" == 0 && "$GOTOOLCHAIN" == go1.27.5 ]]
while [[ "$1" != -o ]]; do shift; done
printf '#!/bin/sh\\n# %s\\necho 0.8.0\\n' "$GOARCH" > "$2"
chmod +x "$2"
`,
    { mode: 0o755 },
  )
  execFileSync('bash', [recipe, work, '0.8.0', dir], {
    env: { ...process.env, PATH: `${dir}:${process.env['PATH'] ?? ''}` },
  })
  copyFileSync(join(dir, 'SHA256SUMS'), join(work, pins))
  merge = commit('chore(release): release v0.8.0')
  git('push', '-q', 'origin', 'main', '--tags')
  fixture('pulls', [[], [pull()]])
  fixture('pull', { ...pull(), merged: true, merged_by: { login: 'merge[bot]', type: 'Bot' } })
  fixture('reviews', [[approval], [{ ...approval, state: 'COMMENTED' }]])
  fixture('permission', { permission: 'write' })
  fixture('runs', [{ workflow_runs: [ci()] }])
}, timeout)

afterEach(() => {
  rmSync(dir, { force: true, recursive: true, maxRetries: 3 })
})

it(
  'rejects dispatch overrides and invalid retry tags without writing outputs',
  () => {
    for (const input of [
      { INPUT_VERSION: '0.9.0' },
      { INPUT_SHA: previous },
      { INPUT_RETRY_TAG: 'v0.8.0\ndry_run=false' },
      { GITHUB_REF: 'refs/heads/side' },
    ]) {
      expect(release('verify', input)).toMatchObject({ output: '', status: 1 })
    }
    expect(release('verify', {}, '--version', '1.0.0').status).toBe(1)
    expect(release('verify', {}, '--sha', previous).status).toBe(1)
  },
  timeout,
)

it(
  'requires a single matching merged PR on main for the exact selector outputs',
  () => {
    expect(
      release('verify', { CANDIDATE_SHA: '', CANDIDATE_PR: '', CANDIDATE_VERSION: '' }).status,
    ).toBe(1)
    expect(release('verify', { CANDIDATE_PR: '46' }).status).toBe(1)
    expect(release('verify', { GITHUB_SHA: previous }).status).toBe(1)
    expect(release('verify', { CANDIDATE_VERSION: '0.9.0' }).stderr).toContain('must agree')
    expect(release('verify', { CANDIDATE_VERSION: '0.6.9' }).stderr).toContain('strictly greater')
    for (const candidates of [
      [],
      [pull(), { ...pull(), number: 48 }],
      [{ ...pull(), merged_at: null }],
      [{ ...pull(), user: { login: 'other' } }],
      [{ ...pull(), title: 'chore(release): release v0.8.1' }],
      [{ ...pull(), labels: [] }],
    ]) {
      fixture('pulls', [candidates])
      expect(release('verify')).toMatchObject({ output: '', status: 1 })
    }
  },
  timeout,
)

it(
  'rejects inconsistent reviewed files even when the candidate and PR title match',
  () => {
    for (const [file, contents] of [
      ['version.txt', '0.8.1'],
      ['.release-please-manifest.json', '{".": "0.8.1"}'],
      ['CHANGELOG.md', '## [0.8.1](url)\n\nOther fixes'],
      ['CHANGELOG.md', '## [0.8.0](url)\n\n## [0.7.1](old)\n\nEarlier fixes'],
    ] as const) {
      const path = join(work, file)
      const original = readFileSync(path)
      writeFileSync(path, contents)
      merge = commit('chore(release): release v0.8.0')
      git('push', '-q', 'origin', 'main')
      fixture('pulls', [[pull()]])
      fixture('runs', [{ workflow_runs: [ci()] }])
      expect(release('verify').stderr).toContain('must agree')
      writeFileSync(path, original)
    }
  },
  timeout,
)

it(
  'accepts a maintainer merge without a separate review and rechecks access before tagging',
  () => {
    fixture('reviews', [[]])
    fixture('pull', { ...pull(), merged: true, merged_by: approval.user })
    const env = bundle()
    fixture('permission', { permission: 'read' })
    expect(release('publish', env).stderr).toContain('No valid maintainer approval')
    expect(git('ls-remote', '--tags', 'origin', tag)).toBe('')
  },
  timeout,
)

it(
  'binds the merge decision to the selected PR, merge commit and final head',
  () => {
    fixture('reviews', [[]])
    for (const mismatch of [
      { number: 48 },
      { merged: false },
      { merge_commit_sha: previous },
      { head: { ...pull().head, sha: previous } },
    ]) {
      fixture('pull', { ...pull(), merged: true, merged_by: approval.user, ...mismatch })
      expect(release('verify').stderr).toContain('does not match the selected release')
    }
  },
  timeout,
)

it(
  'requires a valid final-head review when a bot merges the release PR',
  () => {
    for (const reviews of [
      [],
      [{ ...approval, commit_id: previous }],
      [approval, { ...approval, state: 'DISMISSED' }],
      [approval, { ...approval, state: 'CHANGES_REQUESTED' }],
      [{ ...approval, submitted_at: '2026-12-21T00:00:00Z' }],
    ]) {
      fixture('reviews', [reviews])
      expect(release('verify').stderr).toContain('No valid maintainer approval')
    }
    fixture('pull', { ...pull(), merged: true, merged_by: null })
    fixture('reviews', [[]])
    expect(release('verify').stderr).toContain('No valid maintainer approval')
    fixture('reviews', [[approval]])
    fixture('permission', { permission: 'read' })
    expect(release('verify').stderr).toContain('No valid maintainer approval')
  },
  timeout,
)

it(
  'requires exact push CI and checks the latest attempts of both conditional workflows',
  () => {
    fixture('runs', [
      {
        workflow_runs: [
          { ...ci(), head_sha: previous },
          { ...ci(), event: 'pull_request' },
          { ...ci(), path: '.github/workflows/other.yml' },
        ],
      },
    ])
    expect(release('verify').stderr).toContain('Missing CI')
    for (const [name, path] of [
      ['CI', 'ci'],
      ['Engine', 'engine'],
      ['Image artifacts', 'image-artifacts'],
    ] as const) {
      const run = { ...ci(), name, path: `.github/workflows/${path}.yml` }
      for (const [status, conclusion] of [
        ['in_progress', null],
        ['completed', 'failure'],
      ]) {
        fixture('runs', [
          { workflow_runs: [{ ...run, status, conclusion, run_attempt: 2 }] },
          { workflow_runs: [run, ci()] },
        ])
        expect(release('verify').stderr).toContain(`${name} run`)
      }
    }
  },
  timeout,
)

it(
  'waits for unfinished CI of a merged release, but stops on failed CI and at the time limit',
  () => {
    const running = { ...ci(), conclusion: null, status: 'in_progress' }
    const image = { name: 'Image artifacts', path: '.github/workflows/image-artifacts.yml' }
    // Each pause moves on to the next recorded state. Without one, CI makes no progress.
    writeFileSync(
      join(dir, 'sleep'),
      `#!/usr/bin/env bash
set -euo pipefail
next=("$STATE"/later-*)
[[ ! -e "\${next[0]}" ]] || mv "\${next[0]}" "$STATE/runs"
`,
      { mode: 0o755 },
    )

    // A later push selects the same release and checks the CI of the release commit, not its own.
    writeFileSync(join(work, 'later.md'), '')
    commit('docs: change main after release merge')
    git('push', '-q', 'origin', 'main')
    fixture('runs', [{ workflow_runs: [] }])
    fixture('later-1', [{ workflow_runs: [running, { ...running, ...image }] }])
    fixture('later-2', [{ workflow_runs: [ci(), { ...running, ...image }] }])
    fixture('later-3', [{ workflow_runs: [ci(), { ...ci(), ...image }] }])
    const wait = { CI_WAIT_SECONDS: '600', GITHUB_SHA: git('rev-parse', 'HEAD') }
    const plan = parse(successful('verify', wait).get('plan') ?? '')
    expect(plan).toMatchObject({ pullRequest: 47, sha: merge, tag })
    expect(readdirSync(dir)).not.toContain('later-3')

    fixture('runs', [{ workflow_runs: [running] }])
    fixture('later-1', [{ workflow_runs: [{ ...ci(), conclusion: 'failure' }] }])
    fixture('later-2', [{ workflow_runs: [ci()] }])
    expect(release('verify', wait)).toMatchObject({ output: '', status: 1 })
    rmSync(join(dir, 'later-2'))

    for (const [runs, message] of [
      [[], 'Missing CI'],
      [[running], 'CI run'],
    ] as const) {
      fixture('runs', [{ workflow_runs: runs }])
      const expired = release('verify', { ...wait, CI_WAIT_SECONDS: '1' })
      expect(expired).toMatchObject({ output: '', status: 1 })
      expect(expired.stderr).toContain(message)
    }
  },
  timeout,
)

it(
  'builds the selected revision despite a newer push and refuses to publish a dry run',
  () => {
    writeFileSync(join(work, 'CHANGELOG.md'), 'unreviewed later notes')
    commit('docs: change main after release merge')
    git('push', '-q', 'origin', 'main')
    const env = bundle()
    expect(read('assets/SOURCE_SHA').trim()).toBe(merge)
    const notes = read('assets/RELEASE_NOTES.md')
    expect(notes).toContain('Reviewed entry')
    expect(notes).not.toContain('Previous entry')
    expect(notes).not.toContain('later notes')
    expect(notes).toContain('/compare/v0.7.1...v0.8.0')
    expect(notes).toContain('bomscan-engine_0.8.0_linux_amd64.tar.gz')
    expect(notes).toContain('bomscan-engine_0.8.0_linux_arm64.tar.gz')
    for (const dryRun of ['true', '']) {
      expect(release('publish', { ...env, INPUT_DRY_RUN: dryRun }).stderr).toContain(
        'dry_run=false',
      )
    }
    expect(read('requests')).not.toContain('--method')
    expect(read('requests')).not.toContain('release create')
    expect(git('ls-remote', '--tags', 'origin', tag)).toBe('')
  },
  timeout,
)

it(
  'refuses to build a release whose action pins another engine',
  () => {
    const matching = readFileSync(join(work, pins), 'utf8')
    const [amd64 = '', arm64 = ''] = matching.split('\n')
    for (const wrong of [
      matching.replaceAll('_0.8.0_', '_0.7.1_'),
      `${amd64.replace(CHECKSUM, '0'.repeat(64))}\n${arm64}\n`,
      `${amd64}\n${arm64.replace(CHECKSUM, '0'.repeat(64))}\n`,
      null,
    ]) {
      if (wrong === null) {
        rmSync(join(work, pins))
      } else {
        writeFileSync(join(work, pins), wrong)
      }
      merge = commit('chore(release): release v0.8.0')
      git('push', '-q', 'origin', 'main')
      fixture('pulls', [[pull()]])
      fixture('pull', { ...pull(), merged: true, merged_by: approval.user })
      fixture('runs', [{ workflow_runs: [ci()] }])
      const plan = successful('verify').get('plan') ?? ''
      const build = release('build', { RELEASE_PLAN: plan })
      expect(build).toMatchObject({ output: '', status: 1 })
      expect(build.stderr).toContain(wrong === null ? 'has no engine pins' : 'do not match')
    }
  },
  timeout,
)

it(
  'verifies the original assets of a published tag from before the action pinned its own release',
  () => {
    git('rm', '-q', pins)
    merge = commit('chore(release): release v0.8.0')
    git('tag', '-a', tag, '-m', 'published')
    git('push', '-q', 'origin', 'main', tag)
    fixture('pulls', [[{ ...pull(), labels: [{ name: 'autorelease: tagged' }] }]])
    fixture('pull', { ...pull(), merged: true, merged_by: approval.user })
    fixture('runs', [{ workflow_runs: [ci()] }])
    const assets = join(dir, tag, 'assets')
    mkdirSync(assets, { recursive: true })
    writeFileSync(join(dir, tag, 'meta.json'), JSON.stringify({ isDraft: false, tagName: tag }))
    // The archives of that release carry its commit time, so a new build never has their checksums.
    const names = ['amd64', 'arm64'].map((arch) => `bomscan-engine_0.8.0_linux_${arch}.tar.gz`)
    for (const name of names) {
      writeFileSync(join(assets, name), `original ${name}`)
    }
    writeFileSync(
      join(assets, 'SHA256SUMS'),
      names
        .map(
          (name) => `${createHash('sha256').update(`original ${name}`).digest('hex')}  ${name}\n`,
        )
        .join(''),
    )
    const retry = bundle(tag)
    successful('publish', retry)
    expect(read('requests')).toContain('release download')
    expect(read('requests')).not.toMatch(PUBLICATION)
    writeFileSync(join(assets, names[1] ?? ''), 'broken')
    expect(release('publish', retry).stderr).toContain('Published archive checksums disagree')
  },
  timeout,
)

it(
  'rechecks approval and the complete artifact before writing a tag',
  () => {
    const env = bundle()
    fixture('reviews', [[]])
    expect(release('publish', env).stderr).toContain('No valid maintainer approval')
    fixture('reviews', [[approval]])
    fixture('runs', [{ workflow_runs: [{ ...ci(), status: 'queued', run_attempt: 2 }] }])
    expect(release('publish', env).stderr).toContain('CI run')
    fixture('runs', [{ workflow_runs: [ci()] }])
    for (const name of [
      'SOURCE_SHA',
      'plan.json',
      'RELEASE_NOTES.md',
      'SHA256SUMS',
      'bomscan-engine_0.8.0_linux_arm64.tar.gz',
    ]) {
      const file = join(dir, 'assets', name)
      const saved = readFileSync(file)
      writeFileSync(file, 'wrong')
      expect(release('publish', env).status).toBe(1)
      writeFileSync(file, saved)
    }
    expect(git('ls-remote', '--tags', 'origin', tag)).toBe('')
    expect(read('requests')).not.toContain('release create')
    git('tag', '-a', 'v0.9.0', '-m', 'advance', merge)
    git('push', '-q', 'origin', 'v0.9.0')
    expect(release('publish', env).stderr).toContain('does not advance')
  },
  timeout,
)

it(
  'resumes a corrupt draft without moving the tag, then repairs labels without republishing',
  () => {
    const initial = bundle()
    const interrupted = release('publish', { ...initial, GH_STUB_CORRUPT: 'true' })
    expect(interrupted.status).toBe(1)
    expect(interrupted.stderr).toContain('asset')
    expect(read('requests')).not.toContain('--draft=false')
    expect(read('requests')).not.toContain('--method')
    const original = git('ls-remote', '--tags', 'origin', tag)
    expect(git('cat-file', '-t', tag)).toBe('tag')
    expect(git('rev-parse', `${tag}^{}`)).toBe(merge)
    expect(release('verify').stderr).toContain('retry_tag')

    const retry = bundle(tag)
    fixture('fail-label', true)
    expect(release('publish', retry).status).toBe(1)
    expect(read(`${tag}/meta.json`)).toContain('"isDraft": false')
    expect(read('requests')).toContain('--draft=false --latest')
    expect(read('requests')).toContain('DELETE repos/Visorian/bomscan/issues/47/labels/')
    rmSync(join(dir, 'fail-label'))
    writeFileSync(join(dir, 'requests'), '')
    successful('publish', retry)
    const recovery = read('requests')
    expect(recovery).toContain('release download')
    expect(recovery).not.toContain('release edit')
    expect(recovery).not.toContain('release upload')
    expect(recovery).not.toContain('release create')
    expect(recovery).toContain('POST repos/Visorian/bomscan/issues/47/labels')
    expect(git('ls-remote', '--tags', 'origin', tag)).toBe(original)

    writeFileSync(join(dir, 'requests'), '')
    const verified = bundle(tag)
    successful('publish', verified)
    expect(read('requests')).not.toContain('--method')
    writeFileSync(join(dir, tag, 'assets', 'bomscan-engine_0.8.0_linux_amd64.tar.gz'), 'broken')
    expect(release('publish', verified).stderr).toContain('Published archive checksums disagree')
  },
  timeout,
)

it(
  'keeps Latest and newer pending PRs untouched when resuming an older tag',
  () => {
    git('tag', '-a', tag, '-m', 'interrupted')
    git('push', '-q', 'origin', tag)
    const retry = bundle(tag)
    writeFileSync(join(work, 'version.txt'), '0.9.0')
    const later = commit('chore(release): release v0.9.0')
    git('tag', '-a', 'v0.9.0', '-m', 'published')
    git('push', '-q', 'origin', 'main', '--tags')
    fixture('pulls', [
      [
        pull(),
        { ...pull(), number: 53, merge_commit_sha: later, title: 'chore(release): release v0.9.0' },
      ],
    ])
    successful('publish', retry)
    expect(read('requests')).toContain('--draft=false --latest=false')
    expect(read('requests')).not.toContain('issues/53')
    expect(read('requests')).toContain('issues/47')
  },
  timeout,
)

it(
  'rejects missing and moved tags and cannot use a new tag to bypass the release review',
  () => {
    expect(release('verify', { INPUT_RETRY_TAG: tag }).stderr).toContain('existing annotated tag')
    git('tag', '-a', tag, '-m', 'interrupted')
    git('push', '-q', 'origin', tag)
    fixture('pulls', [[]])
    expect(release('verify', { INPUT_RETRY_TAG: tag }).stderr).toContain('exactly one')
    fixture('pulls', [[pull()]])
    const retry = bundle(tag)
    git('tag', '-f', '-a', tag, '-m', 'replaced')
    git('push', '-q', 'origin', `+refs/tags/${tag}`)
    expect(release('publish', retry).stderr).toContain('target changed')
    git('push', '-q', 'origin', `:refs/tags/${tag}`)
    expect(release('publish', retry).stderr).toContain('existing annotated tag')
    expect(git('ls-remote', '--tags', 'origin', tag)).toBe('')
    git('tag', '-a', 'v0.7.0', '-m', 'forged legacy', previous)
    git('push', '-q', 'origin', 'v0.7.0')
    expect(release('verify', { INPUT_RETRY_TAG: 'v0.7.0' }).stderr).toContain('missing or moved')
    expect(read('requests')).not.toContain('release create')
  },
  timeout,
)

it(
  'releases only the engine archives and the WASI module from a commit that can pack the matching code',
  () => {
    const engine = readFileSync(join(work, pins), 'utf8')
    const asset = 'bomscan-engine_0.8.0_wasip1_wasm.tar.gz'
    mkdirSync(join(work, 'scripts'))
    cpSync(join(root, 'scripts/engine-module.sh'), join(work, 'scripts/engine-module.sh'))
    // The pending release commit still has the matching workspace and the script that packed it.
    mkdirSync(join(work, 'packages/matching'), { recursive: true })
    writeFileSync(join(work, 'package.json'), '{}')
    writeFileSync(join(work, 'packages/matching/package.json'), '{}')
    writeFileSync(
      join(work, 'scripts/matching-package.sh'),
      'echo packed > "$3/visorian-bomscan-matching-$2.tgz"\n',
    )
    merge = commit('chore(release): release v0.8.0')
    git('push', '-q', 'origin', 'main')
    fixture('pulls', [[pull()]])
    fixture('pull', { ...pull(), merged: true, merged_by: approval.user })
    fixture('runs', [{ workflow_runs: [ci()] }])
    const env = bundle()
    const module = readFileSync(join(dir, 'assets', asset))
    const checksum = createHash('sha256').update(module).digest('hex')
    expect(read('assets/SHA256SUMS')).toBe(`${engine}${checksum}  ${asset}\n`)
    expect(read('assets/RELEASE_NOTES.md')).toContain(`| \`${asset}\` |`)

    successful('publish', env)
    const released = join(dir, tag, 'assets', asset)
    expect(readFileSync(released).equals(module)).toBe(true)
    expect(readdirSync(join(dir, tag, 'assets')).toSorted()).toStrictEqual([
      'SHA256SUMS',
      'bomscan-engine_0.8.0_linux_amd64.tar.gz',
      'bomscan-engine_0.8.0_linux_arm64.tar.gz',
      asset,
    ])
    rmSync(released)
    expect(release('publish', bundle(tag)).status).toBe(1)
  },
  timeout,
)

it(
  'verifies an older release against its own assets after the module exists on main',
  () => {
    successful('publish', bundle())
    cpSync(join(root, 'scripts/engine-module.sh'), join(work, 'scripts/engine-module.sh'))
    commit('feat: add the WASI module')
    git('push', '-q', 'origin', 'main')
    successful('publish', bundle(tag))
    expect(read('assets/SHA256SUMS')).toBe(readFileSync(join(work, pins), 'utf8'))
  },
  timeout,
)
