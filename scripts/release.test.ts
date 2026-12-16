import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { fields, parse } from '../shared/json.ts'
import {
  compareSemVer,
  evaluateWorkflowRuns,
  parseChecksums,
  planRelease,
  renderReleaseNotes,
} from './release.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const releaseScript = join(root, 'scripts/release.sh')

const INVALID_VERSION_ERROR = /Invalid requested version/u
const DOWNGRADE_ERROR = /must be strictly greater/u
const NON_MAIN_ERROR = /not on refs\/heads\/main's first-parent history/u
const DOES_NOT_ADVANCE_ERROR = /does not advance the last released commit/u
const CONFLICTING_TAG_ERROR = /already (?:exists and )?points to|already tagged as/u

let repoDir = ''

function git(args: readonly string[], cwd = repoDir): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim()
}

async function commitFile(name: string, content: string, message: string): Promise<string> {
  await writeFile(join(repoDir, name), content)
  git(['add', name])
  git(['commit', '--no-gpg-sign', '-m', message])
  return git(['rev-parse', 'HEAD'])
}

beforeEach(async () => {
  repoDir = await mkdtemp(join(tmpdir(), 'bomscan-release-test-'))
  git(['init', '-b', 'main'])
  git(['config', 'user.name', 'Test User'])
  git(['config', 'user.email', 'test@example.com'])
  git(['config', 'commit.gpgSign', 'false'])
  git(['config', 'tag.gpgSign', 'false'])
  git(['config', 'tag.forceSignAnnotated', 'false'])
}, 60_000)

afterEach(async () => {
  await rm(repoDir, { force: true, maxRetries: 3, recursive: true })
}, 60_000)

it('defaults to 0.1.0 for the first release, ignores unrelated tags, and renders notes without compare link', async () => {
  const c1 = await commitFile('a.txt', '1\n', 'feat(engine): initial engine (#1)')
  const c2 = await commitFile('b.txt', '2\n', 'fix(server): handle empty manifest (#2)')
  git(['tag', '-a', 'not-a-release', '-m', 'ignore me', c1])
  git(['tag', 'v1.0.0-beta.1', c1])

  const plan = planRelease({ cwd: repoDir })
  expect(plan.version).toBe('0.1.0')
  expect(plan.tag).toBe('v0.1.0')
  expect(plan.sha).toBe(c2)
  expect(plan.previousTag).toBeNull()
  expect(plan.alreadyTagged).toBe(false)
  expect(plan.isLatest).toBe(true)
  expect(plan.bump).toBe('initial')
  expect(plan.commitCount).toBe(2)

  const notes = renderReleaseNotes(plan, {
    checksums: parseChecksums(
      `${'a'.repeat(64)}  bomscan-engine_0.1.0_linux_amd64.tar.gz\n${'b'.repeat(64)}  bomscan-engine_0.1.0_linux_arm64.tar.gz\n`,
    ),
    repository: 'Visorian/bomscan',
  })
  expect(notes).toContain('### Features')
  expect(notes).toContain('[#1](https://github.com/Visorian/bomscan/pull/1)')
  expect(notes).toContain('### Fixes')
  expect(notes).toContain('`bomscan-engine_0.1.0_linux_amd64.tar.gz`')
  expect(notes).not.toContain('/compare/')
}, 60_000)

it('computes patch, minor, major, and explicit version bumps and refuses invalid or downgrade versions', async () => {
  const c1 = await commitFile('a.txt', '1\n', 'feat(engine): first (#10)')
  git(['tag', '-a', 'v0.1.0', '-m', 'Release v0.1.0', c1])

  // Patch bump for fix/chore.
  await commitFile('b.txt', '2\n', 'fix(server): fix parsing (#11)')
  expect(planRelease({ cwd: repoDir })).toMatchObject({
    bump: 'patch',
    previousTag: 'v0.1.0',
    tag: 'v0.1.1',
    version: '0.1.1',
  })

  // Minor bump when a feat commit lands.
  await commitFile('c.txt', '3\n', 'feat(client): add import tab (#12)')
  expect(planRelease({ cwd: repoDir })).toMatchObject({
    bump: 'minor',
    tag: 'v0.2.0',
    version: '0.2.0',
  })

  // Explicit version override greater than previous.
  expect(planRelease({ cwd: repoDir, requestedVersion: '0.5.0' })).toMatchObject({
    bump: 'explicit',
    tag: 'v0.5.0',
    version: '0.5.0',
  })

  // Major bump on conventional breaking `!`.
  const c4 = await commitFile('d.txt', '4\n', 'feat(api)!: change response schema (#13)')
  const majorPlan = planRelease({ cwd: repoDir })
  expect(majorPlan).toMatchObject({
    bump: 'major',
    previousTag: 'v0.1.0',
    sha: c4,
    tag: 'v1.0.0',
    version: '1.0.0',
  })

  const notes = renderReleaseNotes(majorPlan, { repository: 'Visorian/bomscan' })
  expect(notes).toContain('### Breaking Changes')
  expect(notes).toContain('https://github.com/Visorian/bomscan/compare/v0.1.0...v1.0.0')

  // Rejects downgrades, equal versions, and invalid SemVer.
  expect(() => planRelease({ cwd: repoDir, requestedVersion: '0.1.0' })).toThrow(DOWNGRADE_ERROR)
  expect(() => planRelease({ cwd: repoDir, requestedVersion: '0.0.9' })).toThrow(DOWNGRADE_ERROR)
  expect(() => planRelease({ cwd: repoDir, requestedVersion: 'v1.0.0' })).toThrow(
    INVALID_VERSION_ERROR,
  )
  expect(() => planRelease({ cwd: repoDir, requestedVersion: '1.2' })).toThrow(
    INVALID_VERSION_ERROR,
  )
}, 60_000)

it('handles resume on tagged commits, preserves latest when resuming an older tag, and enforces first-parent and historical advancement', async () => {
  const c1 = await commitFile('a.txt', '1\n', 'feat: base (#1)')
  const c2 = await commitFile('b.txt', '2\n', 'fix: mid (#2)')
  git(['tag', '-a', 'v0.1.0', '-m', 'v0.1.0', c2])
  const c3 = await commitFile('c.txt', '3\n', 'feat: second (#3)')
  git(['tag', '-a', 'v0.2.0', '-m', 'v0.2.0', c3])
  const c4 = await commitFile('d.txt', '4\n', 'fix: after v0.2.0 (#4)')
  const c5 = await commitFile('e.txt', '5\n', 'chore: head (#5)')

  // Resuming latest tagged commit c3 sets isLatest=true.
  expect(planRelease({ cwd: repoDir, targetSha: c3 })).toMatchObject({
    alreadyTagged: true,
    bump: 'resume',
    isLatest: true,
    previousTag: 'v0.1.0',
    tag: 'v0.2.0',
  })

  // Resuming older tagged commit c2 preserves current latest (isLatest=false).
  expect(planRelease({ cwd: repoDir, targetSha: c2 })).toMatchObject({
    alreadyTagged: true,
    bump: 'resume',
    isLatest: false,
    previousTag: null,
    tag: 'v0.1.0',
  })

  // Resuming c2 with a conflicting explicit version fails.
  expect(() => planRelease({ cwd: repoDir, requestedVersion: '0.9.0', targetSha: c2 })).toThrow(
    CONFLICTING_TAG_ERROR,
  )

  // Untagged historical commit c1 (before last release c3) MUST be refused.
  expect(() => planRelease({ cwd: repoDir, targetSha: c1 })).toThrow(DOES_NOT_ADVANCE_ERROR)

  // Untagged historical commit c4 (strictly after last release c3, before head c5) is allowed.
  const histPlan = planRelease({ cwd: repoDir, targetSha: c4 })
  expect(histPlan).toMatchObject({
    alreadyTagged: false,
    bump: 'patch',
    commitCount: 1,
    isLatest: true,
    previousTag: 'v0.2.0',
    sha: c4,
    version: '0.2.1',
  })

  // Conflicting tag already pointing elsewhere fails.
  git(['checkout', '-b', 'side-branch', c1])
  const sideCommit = await commitFile('side.txt', 'x\n', 'feat: side')
  git(['tag', 'v0.2.1', sideCommit])
  git(['checkout', 'main'])
  expect(() => planRelease({ cwd: repoDir, targetSha: sideCommit })).toThrow(NON_MAIN_ERROR)
  expect(() => planRelease({ cwd: repoDir, targetSha: c5 })).toThrow(CONFLICTING_TAG_ERROR)

  expect(compareSemVer('0.2.0', '0.10.0')).toBeLessThan(0)
}, 60_000)

it('verifies CI workflow runs including optional path-filtered workflows and rerun attempts', () => {
  // Missing CI fails.
  expect(evaluateWorkflowRuns([]).ok).toBe(false)

  // CI success alone passes when Engine and Image artifacts did not trigger.
  expect(
    evaluateWorkflowRuns([
      {
        conclusion: 'success',
        htmlUrl: 'https://github.com/Visorian/bomscan/actions/runs/100',
        id: 100,
        name: 'CI',
        runAttempt: 1,
        status: 'completed',
      },
    ]).ok,
  ).toBe(true)

  // Pending rerun of CI fails.
  expect(
    evaluateWorkflowRuns([
      {
        conclusion: null,
        htmlUrl: null,
        id: 100,
        name: 'CI',
        runAttempt: 2,
        status: 'in_progress',
      },
    ]).ok,
  ).toBe(false)

  // Failed Engine workflow when present fails.
  const failedEngine = evaluateWorkflowRuns([
    {
      conclusion: 'success',
      htmlUrl: null,
      id: 100,
      name: 'CI',
      runAttempt: 1,
      status: 'completed',
    },
    {
      conclusion: 'failure',
      htmlUrl: null,
      id: 101,
      name: 'Engine',
      runAttempt: 2,
      status: 'completed',
    },
  ])
  expect(failedEngine.ok).toBe(false)
  expect(failedEngine.errors[0]).toContain('Engine')

  // All three succeeding passes.
  expect(
    evaluateWorkflowRuns([
      {
        conclusion: 'success',
        htmlUrl: null,
        id: 100,
        name: 'CI',
        runAttempt: 1,
        status: 'completed',
      },
      {
        conclusion: 'success',
        htmlUrl: null,
        id: 101,
        name: 'Engine',
        runAttempt: 1,
        status: 'completed',
      },
      {
        conclusion: 'success',
        htmlUrl: null,
        id: 102,
        name: 'Image artifacts',
        runAttempt: 1,
        status: 'completed',
      },
    ]).ok,
  ).toBe(true)
})

function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex')
}

function runReleaseSh(
  args: readonly string[],
  env: Readonly<Record<string, string>>,
): { readonly ok: boolean; readonly stdout: string; readonly stderr: string } {
  try {
    const stdout = execFileSync('bash', [releaseScript, ...args], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { ok: true, stderr: '', stdout }
  } catch (error) {
    const info =
      typeof error === 'object' && error !== null ? fields(error) : new Map<string, unknown>()
    const rawStderr = info.get('stderr')
    const rawStdout = info.get('stdout')
    return {
      ok: false,
      stderr: typeof rawStderr === 'string' ? rawStderr : '',
      stdout: typeof rawStdout === 'string' ? rawStdout : '',
    }
  }
}

async function writeReleaseBundleFixture(
  dir: string,
  version: string,
  sha: string,
  salt: string,
): Promise<void> {
  await mkdir(dir)
  const amdFile = `bomscan-engine_${version}_linux_amd64.tar.gz`
  const armFile = `bomscan-engine_${version}_linux_arm64.tar.gz`
  const amdData = `amd64-${version}-${salt}\n`
  const armData = `arm64-${version}-${salt}\n`
  await writeFile(join(dir, amdFile), amdData)
  await writeFile(join(dir, armFile), armData)
  await writeFile(
    join(dir, 'SHA256SUMS'),
    `${sha256Hex(amdData)}  ${amdFile}\n${sha256Hex(armData)}  ${armFile}\n`,
  )
  await writeFile(join(dir, 'RELEASE_NOTES.md'), `## v${version}\n`)
  await writeFile(join(dir, 'SOURCE_SHA'), `${sha}\n`)
}

async function readMetaFlags(
  path: string,
): Promise<{ readonly isDraft: boolean; readonly isLatest: boolean }> {
  const data = fields(parse(await readFile(path, 'utf8')))
  return {
    isDraft: data.get('isDraft') === true,
    isLatest: data.get('isLatest') === true,
  }
}

it('rejects multiline version injection in resolve before writing GITHUB_OUTPUT', async () => {
  const outputPath = join(repoDir, 'github-output.txt')
  await writeFile(outputPath, '')
  await commitFile('a.txt', '1\n', 'feat: initial')

  const injected = runReleaseSh(['resolve'], {
    GITHUB_OUTPUT: outputPath,
    GITHUB_REF: 'refs/heads/main',
    INPUT_DRY_RUN: 'true',
    INPUT_VERSION: '0.1.0\ndry_run=false',
    RELEASE_REPO_DIR: repoDir,
  })
  expect(injected.ok).toBe(false)
  expect(injected.stderr).toContain('newline')
  await expect(readFile(outputPath, 'utf8')).resolves.toBe('')

  const badSemver = runReleaseSh(['resolve'], {
    GITHUB_OUTPUT: outputPath,
    GITHUB_REF: 'refs/heads/main',
    INPUT_DRY_RUN: 'true',
    INPUT_VERSION: 'v0.1.0',
    RELEASE_REPO_DIR: repoDir,
  })
  expect(badSemver.ok).toBe(false)
  await expect(readFile(outputPath, 'utf8')).resolves.toBe('')
}, 60_000)

it('creates, idempotently verifies, and guards conflicting or stale annotated tags via scripts/release.sh tag', async () => {
  const bareDir = join(repoDir, 'remote.git')
  const workDir = join(repoDir, 'work')
  const otherDir = join(repoDir, 'other')
  await mkdir(bareDir, { recursive: true })
  await mkdir(workDir, { recursive: true })
  git(['init', '--bare', '-b', 'main'], bareDir)
  git(['init', '-b', 'main'], workDir)
  git(['config', 'user.name', 'Test User'], workDir)
  git(['config', 'user.email', 'test@example.com'], workDir)
  git(['config', 'commit.gpgSign', 'false'], workDir)
  git(['config', 'tag.gpgSign', 'false'], workDir)
  git(['config', 'tag.forceSignAnnotated', 'false'], workDir)
  git(['remote', 'add', 'origin', bareDir], workDir)

  await writeFile(join(workDir, 'a.txt'), 'v1\n')
  git(['add', 'a.txt'], workDir)
  git(['commit', '--no-gpg-sign', '-m', 'feat: first'], workDir)
  const c1 = git(['rev-parse', 'HEAD'], workDir)
  await writeFile(join(workDir, 'b.txt'), 'v2\n')
  git(['add', 'b.txt'], workDir)
  git(['commit', '--no-gpg-sign', '-m', 'fix: second'], workDir)
  const c2 = git(['rev-parse', 'HEAD'], workDir)
  git(['push', '-u', 'origin', 'main'], workDir)

  // First run creates and pushes annotated tag on c1.
  const first = runReleaseSh(['tag', '--sha', c1, '--tag', 'v0.1.0'], {
    RELEASE_REPO_DIR: workDir,
  })
  expect(first.stderr).toBe('')
  expect(first.ok).toBe(true)
  expect(git(['rev-parse', 'v0.1.0^{commit}'], bareDir)).toBe(c1)

  // Idempotent rerun on same SHA succeeds.
  const rerun = runReleaseSh(['tag', '--sha', c1, '--tag', 'v0.1.0'], {
    RELEASE_REPO_DIR: workDir,
  })
  expect(rerun.ok).toBe(true)
  expect(rerun.stdout).toContain('continuing idempotently')

  // Conflicting tag pointing to different SHA fails loudly.
  const conflict = runReleaseSh(['tag', '--sha', c2, '--tag', 'v0.1.0'], {
    RELEASE_REPO_DIR: workDir,
  })
  expect(conflict.ok).toBe(false)

  // Stale checkout test: advance remote in a second clone to c3 tagged v0.2.0 while workDir stays
  // behind at c2 (untagged). Retrying tag for untagged c2 MUST fail against live remote state!
  git(['clone', bareDir, otherDir], repoDir)
  git(['config', 'user.name', 'Test User'], otherDir)
  git(['config', 'user.email', 'test@example.com'], otherDir)
  git(['config', 'commit.gpgSign', 'false'], otherDir)
  git(['config', 'tag.gpgSign', 'false'], otherDir)
  git(['config', 'tag.forceSignAnnotated', 'false'], otherDir)
  await writeFile(join(otherDir, 'c.txt'), 'v3\n')
  git(['add', 'c.txt'], otherDir)
  git(['commit', '--no-gpg-sign', '-m', 'feat: third'], otherDir)
  const c3 = git(['rev-parse', 'HEAD'], otherDir)
  git(['tag', '-a', 'v0.2.0', '-m', 'Release v0.2.0', c3], otherDir)
  git(['push', 'origin', 'main', 'refs/tags/v0.2.0'], otherDir)

  const staleTagAttempt = runReleaseSh(['tag', '--sha', c2, '--tag', 'v0.1.1'], {
    RELEASE_REPO_DIR: workDir,
  })
  expect(staleTagAttempt.ok).toBe(false)
  expect(staleTagAttempt.stderr).toContain('does not advance')
}, 60_000)

it('verifies draft assets, recomputes live latest on stale retry, requires SOURCE_SHA, and cleans temp dirs on failure', async () => {
  const bareDir = join(repoDir, 'pub-remote.git')
  const staleCheckout = join(repoDir, 'pub-stale')
  const liveCheckout = join(repoDir, 'pub-live')
  const binDir = join(repoDir, 'stub-bin')
  const stateDir = join(repoDir, 'gh-state')
  const isolatedTmp = join(repoDir, 'tmp')
  const logFile = join(repoDir, 'gh.log')
  await Promise.all([
    mkdir(bareDir, { recursive: true }),
    mkdir(staleCheckout, { recursive: true }),
    mkdir(binDir, { recursive: true }),
    mkdir(stateDir, { recursive: true }),
    mkdir(isolatedTmp, { recursive: true }),
  ])

  git(['init', '--bare', '-b', 'main'], bareDir)
  git(['init', '-b', 'main'], staleCheckout)
  git(['config', 'user.name', 'Test User'], staleCheckout)
  git(['config', 'user.email', 'test@example.com'], staleCheckout)
  git(['config', 'commit.gpgSign', 'false'], staleCheckout)
  git(['config', 'tag.gpgSign', 'false'], staleCheckout)
  git(['config', 'tag.forceSignAnnotated', 'false'], staleCheckout)
  git(['remote', 'add', 'origin', bareDir], staleCheckout)

  await writeFile(join(staleCheckout, 'a.txt'), 'v1\n')
  git(['add', 'a.txt'], staleCheckout)
  git(['commit', '--no-gpg-sign', '-m', 'feat: first'], staleCheckout)
  const c1 = git(['rev-parse', 'HEAD'], staleCheckout)
  git(['tag', '-a', 'v0.1.0', '-m', 'Release v0.1.0', c1], staleCheckout)
  git(['push', '-u', 'origin', 'main', 'refs/tags/v0.1.0'], staleCheckout)

  // Advance origin/main in a separate clone to c2 (v0.2.0) and c3 (untagged v0.3.0 candidate)
  // while leaving `staleCheckout` pinned at c1 (simulating a retried publish job from v0.1.0!).
  git(['clone', bareDir, liveCheckout], repoDir)
  git(['config', 'user.name', 'Test User'], liveCheckout)
  git(['config', 'user.email', 'test@example.com'], liveCheckout)
  git(['config', 'commit.gpgSign', 'false'], liveCheckout)
  git(['config', 'tag.gpgSign', 'false'], liveCheckout)
  git(['config', 'tag.forceSignAnnotated', 'false'], liveCheckout)
  await writeFile(join(liveCheckout, 'b.txt'), 'v2\n')
  git(['add', 'b.txt'], liveCheckout)
  git(['commit', '--no-gpg-sign', '-m', 'feat: second'], liveCheckout)
  const c2 = git(['rev-parse', 'HEAD'], liveCheckout)
  git(['tag', '-a', 'v0.2.0', '-m', 'Release v0.2.0', c2], liveCheckout)
  await writeFile(join(liveCheckout, 'c.txt'), 'v3\n')
  git(['add', 'c.txt'], liveCheckout)
  git(['commit', '--no-gpg-sign', '-m', 'feat: third'], liveCheckout)
  const c3 = git(['rev-parse', 'HEAD'], liveCheckout)
  git(['push', 'origin', 'main', 'refs/tags/v0.2.0'], liveCheckout)

  // Stub `gh` CLI implementing stateful release create/view/upload/download/edit.
  const ghStub = `#!/usr/bin/env bash
set -euo pipefail
STATE_DIR="\${GH_STUB_STATE}"
LOG_FILE="\${GH_STUB_LOG}"
printf '%s\\n' "$*" >> "$LOG_FILE"

cmd="$1"; sub="$2"; shift 2
if [[ "$cmd" != "release" ]]; then exit 99; fi
tag="$1"; shift
rel_dir="\${STATE_DIR}/\${tag}"

case "$sub" in
  view)
    [[ -f "\${rel_dir}/meta.json" ]] || exit 1
    assets_json="[]"
    if [[ -d "\${rel_dir}/assets" ]]; then
      assets_json="$(
        for f in "\${rel_dir}/assets"/*; do
          [[ -f "$f" ]] || continue
          sz="$(wc -c < "$f" | tr -d ' ')"
          jq -nc --arg n "$(basename "$f")" --argjson s "$sz" '{name:$n,size:$s}'
        done | jq -sc '.'
      )"
    fi
    jq --argjson a "$assets_json" '. + {assets: $a}' "\${rel_dir}/meta.json"
    ;;
  create)
    mkdir -p "\${rel_dir}/assets"
    jq -nc --arg tag "$tag" '{tagName:$tag,isDraft:true,isLatest:false}' > "\${rel_dir}/meta.json"
    ;;
  upload)
    mkdir -p "\${rel_dir}/assets"
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo) shift 2 ;;
        --clobber) shift ;;
        *)
          cp "$1" "\${rel_dir}/assets/$(basename "$1")"
          if [[ "\${GH_STUB_CORRUPT:-false}" == "true" && "$(basename "$1")" == *amd64* ]]; then
            printf 'CORRUPTED' > "\${rel_dir}/assets/$(basename "$1")"
          fi
          shift
          ;;
      esac
    done
    ;;
  download)
    dir="."
    patterns=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo) shift 2 ;;
        --dir) dir="$2"; shift 2 ;;
        --pattern) patterns+=("$2"); shift 2 ;;
        *) shift ;;
      esac
    done
    for p in "\${patterns[@]}"; do
      cp "\${rel_dir}/assets/\${p}" "\${dir}/\${p}"
    done
    ;;
  edit)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo|--title|--notes-file) shift 2 ;;
        --draft=false)
          jq '.isDraft = false' "\${rel_dir}/meta.json" > "\${rel_dir}/meta.tmp" && mv "\${rel_dir}/meta.tmp" "\${rel_dir}/meta.json"
          shift ;;
        --latest)
          jq '.isLatest = true' "\${rel_dir}/meta.json" > "\${rel_dir}/meta.tmp" && mv "\${rel_dir}/meta.tmp" "\${rel_dir}/meta.json"
          shift ;;
        --latest=false)
          jq '.isLatest = false' "\${rel_dir}/meta.json" > "\${rel_dir}/meta.tmp" && mv "\${rel_dir}/meta.tmp" "\${rel_dir}/meta.json"
          shift ;;
        *) shift ;;
      esac
    done
    ;;
  *) exit 98 ;;
esac
`
  await writeFile(join(binDir, 'gh'), ghStub, { mode: 0o755 })

  const stubEnv = {
    GH_STUB_LOG: logFile,
    GH_STUB_STATE: stateDir,
    PATH: `${binDir}:${process.env['PATH'] ?? ''}`,
    RELEASE_REPO_DIR: liveCheckout,
    TMPDIR: isolatedTmp,
  }

  // 1. Fresh publish of latest tag v0.2.0 creates draft, verifies assets, promotes with --latest.
  const assetsV2 = join(repoDir, 'assets-v020')
  await writeReleaseBundleFixture(assetsV2, '0.2.0', c2, 'build-1')
  const fresh = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      assetsV2,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.2.0',
      '--version',
      '0.2.0',
      '--sha',
      c2,
    ],
    stubEnv,
  )
  expect(fresh.stderr).toBe('')
  expect(fresh.ok).toBe(true)
  await expect(readMetaFlags(join(stateDir, 'v0.2.0', 'meta.json'))).resolves.toStrictEqual({
    isDraft: false,
    isLatest: true,
  })

  // 2. Rerunning already-published v0.2.0 with DIFFERENT rebuilt archive bytes verifies the
  // published release without mutating it (compatible with immutable releases).
  const rebuiltV2 = join(repoDir, 'assets-v020-rebuilt')
  await writeReleaseBundleFixture(rebuiltV2, '0.2.0', c2, 'build-2-different-bytes')
  await writeFile(logFile, '')
  const rerunPublished = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      rebuiltV2,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.2.0',
      '--version',
      '0.2.0',
      '--sha',
      c2,
    ],
    stubEnv,
  )
  expect(rerunPublished.stderr).toBe('')
  expect(rerunPublished.ok).toBe(true)
  const rerunLog = await readFile(logFile, 'utf8')
  expect(rerunLog).not.toContain('release create')
  expect(rerunLog).not.toContain('release upload')
  expect(rerunLog).not.toContain('release edit')

  // 3. Stale-retry test: v0.1.0 failed after creating its draft BEFORE v0.2.0 published.
  // Retry runs from `staleCheckout` (local main still at c1!) WITH a stale plan.json claiming
  // isLatest=true AND stale --is-latest true. Live fetch MUST detect v0.2.0 and promote with --latest=false!
  const assetsV1 = join(repoDir, 'assets-v010')
  await writeReleaseBundleFixture(assetsV1, '0.1.0', c1, 'older')
  await writeFile(
    join(assetsV1, 'plan.json'),
    JSON.stringify({ isLatest: true, sha: c1, tag: 'v0.1.0', version: '0.1.0' }),
  )
  await mkdir(join(stateDir, 'v0.1.0', 'assets'), { recursive: true })
  await writeFile(
    join(stateDir, 'v0.1.0', 'meta.json'),
    JSON.stringify({ isDraft: true, isLatest: false, tagName: 'v0.1.0' }),
  )
  await writeFile(logFile, '')
  const staleRetry = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      assetsV1,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.1.0',
      '--version',
      '0.1.0',
      '--sha',
      c1,
      '--is-latest',
      'true',
    ],
    { ...stubEnv, RELEASE_REPO_DIR: staleCheckout },
  )
  expect(staleRetry.stderr).toBe('')
  expect(staleRetry.ok).toBe(true)
  const olderLog = await readFile(logFile, 'utf8')
  expect(olderLog).not.toContain('release create')
  expect(olderLog).toContain('--latest=false')
  await expect(readMetaFlags(join(stateDir, 'v0.1.0', 'meta.json'))).resolves.toStrictEqual({
    isDraft: false,
    isLatest: false,
  })

  // 3b. Remote tag deletion: delete v0.2.0 from the bare remote after staleCheckout has already
  // cached v0.2.0 locally; live fetch MUST prune stale local v0.2.0 so v0.1.0 becomes Latest again!
  git(['tag', '-d', 'v0.2.0'], bareDir)
  await writeFile(
    join(stateDir, 'v0.1.0', 'meta.json'),
    JSON.stringify({ isDraft: true, isLatest: false, tagName: 'v0.1.0' }),
  )
  await writeFile(logFile, '')
  const afterRemoteDelete = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      assetsV1,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.1.0',
      '--version',
      '0.1.0',
      '--sha',
      c1,
    ],
    { ...stubEnv, RELEASE_REPO_DIR: staleCheckout },
  )
  expect(afterRemoteDelete.stderr).toBe('')
  expect(afterRemoteDelete.ok).toBe(true)
  await expect(readMetaFlags(join(stateDir, 'v0.1.0', 'meta.json'))).resolves.toStrictEqual({
    isDraft: false,
    isLatest: true,
  })
  // Restore v0.2.0 on bare remote for subsequent cases.
  git(['push', 'origin', 'refs/tags/v0.2.0'], liveCheckout)

  // 4. Corrupted draft upload aborts BEFORE promotion (--draft=false is never called)
  // AND cleans up its temporary verification directory on failure!
  const assetsV3 = join(repoDir, 'assets-v030')
  await writeReleaseBundleFixture(assetsV3, '0.3.0', c3, 'v030')
  await writeFile(logFile, '')
  const corrupted = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      assetsV3,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.3.0',
      '--version',
      '0.3.0',
      '--sha',
      c3,
    ],
    { ...stubEnv, GH_STUB_CORRUPT: 'true' },
  )
  expect(corrupted.ok).toBe(false)
  const corruptedLog = await readFile(logFile, 'utf8')
  expect(corruptedLog).not.toContain('--draft=false')
  await expect(readdir(isolatedTmp)).resolves.toStrictEqual([])

  // 5. Missing SOURCE_SHA aborts BEFORE touching GitHub.
  await rm(join(assetsV3, 'SOURCE_SHA'))
  await writeFile(logFile, '')
  const missingMarker = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      assetsV3,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.3.0',
      '--version',
      '0.3.0',
      '--sha',
      c3,
    ],
    stubEnv,
  )
  expect(missingMarker.ok).toBe(false)
  expect(missingMarker.stderr).toContain('Missing')
  expect(missingMarker.stderr).toContain('SOURCE_SHA')
  await expect(readFile(logFile, 'utf8')).resolves.toBe('')

  // 6. Mismatched SOURCE_SHA aborts BEFORE touching GitHub.
  await writeFile(join(assetsV3, 'SOURCE_SHA'), `${'b'.repeat(40)}\n`)
  await writeFile(logFile, '')
  const mismatch = runReleaseSh(
    [
      'publish',
      '--assets-dir',
      assetsV3,
      '--repo',
      'Visorian/bomscan',
      '--tag',
      'v0.3.0',
      '--version',
      '0.3.0',
      '--sha',
      c3,
    ],
    stubEnv,
  )
  expect(mismatch.ok).toBe(false)
  expect(mismatch.stderr).toContain('SOURCE_SHA')
  await expect(readFile(logFile, 'utf8')).resolves.toBe('')
}, 60_000)
