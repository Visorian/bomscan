import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const branch = 'release-please--branches--main'
const pins = 'actions/image-sbom/engine.sha256'
const PINS_090 =
  /^[a-f0-9]{64} {2}bomscan-engine_0\.9\.0_linux_amd64\.tar\.gz\n[a-f0-9]{64} {2}bomscan-engine_0\.9\.0_linux_arm64\.tar\.gz$/u
const timeout = 60_000
let dir: string
let origin: string
let work: string

function run(command: string, args: readonly string[], env: Record<string, string> = {}) {
  return spawnSync(command, args, {
    cwd: work,
    encoding: 'utf8',
    env: {
      GITHUB_OUTPUT: join(dir, 'output'),
      GITHUB_REPOSITORY: 'Visorian/bomscan',
      HOME: dir,
      ORIGIN: origin,
      OUT_DIR: join(dir, 'out'),
      PATH: `${join(dir, 'bin')}:${process.env['PATH'] ?? ''}`,
      RELEASE_AUTHOR: 'bomscan-release[bot]',
      RELEASE_BRANCH: branch,
      RUNNER_TOOL_CACHE: join(dir, 'tool-cache'),
      STATE: dir,
      ...env,
    },
  })
}

function git(...args: readonly string[]): string {
  return execFileSync('git', args, { cwd: work, encoding: 'utf8' }).trim()
}

function commit(message: string, files: Record<string, string>): string {
  for (const [path, contents] of Object.entries(files)) {
    writeFileSync(join(work, path), contents)
  }
  git('add', '.')
  git('commit', '-qm', message)
  return git('rev-parse', 'HEAD')
}

function pinsCommand(command: string, env: Record<string, string> = {}) {
  writeFileSync(join(dir, 'output'), '')
  writeFileSync(join(dir, 'requests'), '')
  rmSync(join(dir, 'out'), { force: true, recursive: true })
  const result = run('bash', ['scripts/engine-pins.sh', command], env)
  return { ...result, output: readFileSync(join(dir, 'output'), 'utf8') }
}

function successful(command: string): string {
  const result = pinsCommand(command)
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout)
  }
  return result.output
}

/** The commit step reads what prepare left behind, so it must not start from a clean directory. */
function pinCommit(head: string, env: Record<string, string> = {}) {
  return run('bash', ['scripts/engine-pins.sh', 'commit'], { PR_HEAD: head, ...env })
}

function pinRelease(): string {
  git('fetch', '-q', 'origin')
  const head = git('rev-parse', `origin/${branch}`)
  expect(successful('prepare')).toBe(`head=${head}\n`)
  expect(pinCommit(head)).toMatchObject({ status: 0 })
  git('fetch', '-q', 'origin')
  return git('rev-parse', `origin/${branch}`)
}

/** What Release Please does: rewrite its branch as one commit on the current main. */
function releasePlease(version: string): string {
  git('switch', '-qC', 'release', 'main')
  const head = commit(`chore(release): release v${version}`, { 'version.txt': `${version}\n` })
  git('push', '-qf', 'origin', `release:${branch}`)
  git('switch', '-q', 'main')
  return head
}

function pushMain(message: string, files: Record<string, string>): string {
  const sha = commit(message, files)
  git('push', '-q', 'origin', 'main')
  return sha
}

/** Checks out what pull_request runs see: the head merged into the current main. */
function checkoutMerge(ref: string): void {
  git('switch', '-q', '--detach', 'main')
  git('merge', '-q', '--no-ff', '-m', 'proposed merge', ref)
}

/** Runs the checked-out action without a network: only the tool cache can supply the engine. */
function runAction() {
  const temp = mkdtempSync(join(dir, 'runner-'))
  const result = run('bash', ['actions/image-sbom/image-sbom.sh'], {
    BUILD_SHA: 'a'.repeat(40),
    IMAGES: JSON.stringify([
      { reference: `r.example/app@sha256:${'b'.repeat(64)}`, service: 'app' },
    ]),
    INSECURE_IGNORE_TLOG: 'false',
    PUBLIC_KEYS: '',
    RUNNER_ARCH: 'X64',
    RUNNER_OS: 'Linux',
    RUNNER_TEMP: temp,
    RUN_ID: '1',
    RUN_URL: 'https://github.com/Visorian/bomscan/actions/runs/1',
  })
  const bundle = join(temp, 'bomscan-sboms/bomscan-sboms.json')
  if (!existsSync(bundle)) {
    return { ...result, engine: null }
  }
  const [image] = array(fields(parse(readFileSync(bundle, 'utf8'))).get('images'))
  const [component] = array(fields(fields(image).get('sbom')).get('components'))
  return { ...result, engine: string(fields(component).get('name')) }
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'bomscan-engine-pins-'))
  work = join(dir, 'work')
  origin = join(dir, 'origin.git')
  for (const path of ['bin', 'work/scripts', 'work/engine', 'work/actions']) {
    mkdirSync(join(dir, path), { recursive: true })
  }
  cpSync(join(root, 'actions/image-sbom'), join(work, 'actions/image-sbom'), { recursive: true })
  for (const name of ['engine-archives.sh', 'engine-pins.sh']) {
    copyFileSync(join(root, 'scripts', name), join(work, 'scripts', name))
  }
  copyFileSync(join(root, 'scripts/fixtures/pins-gh.sh'), join(dir, 'bin/gh'))
  // The "compiled" engine carries its source, target and toolchain, and scans as that source.
  writeFileSync(
    join(dir, 'bin/go'),
    `#!/usr/bin/env bash
set -euo pipefail
source="$(cat "$2/engine.go")"
[[ "$*" =~ main.version=([0-9.]+) ]]
while [[ "$1" != -o ]]; do shift; done
cat > "$2" <<END
#!/usr/bin/env bash
# $GOOS $GOARCH $GOTOOLCHAIN
if [[ "\\$1" == version ]]; then echo \${BASH_REMATCH[1]}; exit; fi
if [[ "\\$1" != fetch ]]; then exit 2; fi
while [[ "\\$1" != --output ]]; do shift; done
mkdir -p "\\$2"
echo '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"$source"}]}' > "\\$2/sbom.cdx.json"
echo '{"platform":{"os":"linux","architecture":"amd64"}}' > "\\$2/receipt.json"
END
chmod +x "$2"
`,
  )
  writeFileSync(join(dir, 'bin/curl'), '#!/bin/sh\necho "404 $*" >&2\nexit 22\n')
  for (const name of ['curl', 'gh', 'go']) {
    execFileSync('chmod', ['755', join(dir, 'bin', name)])
  }
  writeFileSync(join(dir, 'releases'), '[{"tag_name":"v0.8.0"}]')

  git('init', '-q', '-b', 'main')
  for (const [key, value] of [
    ['user.name', 'Fixture'],
    ['user.email', 'fixture@example.com'],
    ['commit.gpgSign', 'false'],
  ] as const) {
    git('config', key, value)
  }
  git('init', '--bare', '-q', '-b', 'main', origin)
  git('remote', 'add', 'origin', origin)
  pushMain('feat: first', {
    [pins]: ['amd64', 'arm64']
      .map((arch) => `${'0'.repeat(64)}  bomscan-engine_0.8.0_linux_${arch}.tar.gz\n`)
      .join(''),
    'engine/engine.go': 'engine-one',
    'engine/go.mod': 'module fixture\n\ngo 1.27.4\n\ntoolchain go1.27.5\n',
    'version.txt': '0.8.0\n',
  })
}, timeout)

afterEach(() => {
  rmSync(dir, { force: true, maxRetries: 3, recursive: true })
})

it(
  'pins a new version once and leaves matching pins alone',
  () => {
    const proposed = releasePlease('0.9.0')
    checkoutMerge(proposed)
    expect(pinsCommand('check')).toMatchObject({ status: 1 })
    git('switch', '-q', 'main')

    const pinned = pinRelease()
    expect(git('show', '-s', '--format=%P %s', pinned)).toBe(
      `${proposed} chore(release): pin the v0.9.0 engine archives`,
    )
    expect(git('diff', '--name-only', proposed, pinned)).toBe(pins)
    expect(git('show', `${pinned}:${pins}`)).toMatch(PINS_090)
    checkoutMerge(pinned)
    successful('check')

    git('switch', '-q', 'main')
    expect(successful('prepare')).toBe('')
    expect(git('ls-remote', 'origin', branch)).toContain(pinned)
  },
  timeout,
)

it(
  'pins again after Release Please rewrites its branch',
  () => {
    releasePlease('0.9.0')
    const first = pinRelease()
    pushMain('feat: more', { 'engine/engine.go': 'engine-two' })
    const rewritten = releasePlease('0.10.0')
    expect(git('show', `${rewritten}:${pins}`)).toContain('_0.8.0_')

    const second = pinRelease()
    expect(git('show', '-s', '--format=%P', second)).toBe(rewritten)
    expect(git('show', `${second}:${pins}`)).toContain('_0.10.0_')
    expect(() => git('merge-base', '--is-ancestor', first, second)).toThrow('Command failed')
  },
  timeout,
)

it(
  'rejects the proposed merge after an engine change on main until Release Please refreshes its PR',
  () => {
    releasePlease('0.9.0')
    const stale = pinRelease()
    pushMain('refactor: engine', { 'engine/engine.go': 'engine-two' })
    // The pins still match the PR head, so only the check of the proposed merge can catch this.
    expect(successful('prepare')).toBe('')
    checkoutMerge(stale)
    expect(pinsCommand('check').stderr).toContain('does not match the engine')

    git('switch', '-q', 'main')
    releasePlease('0.9.0')
    const pinned = pinRelease()
    expect(git('show', `${pinned}:${pins}`)).not.toBe(git('show', `${stale}:${pins}`))
    checkoutMerge(pinned)
    successful('check')
  },
  timeout,
)

it(
  'stops without moving the branch if its head advanced, was rewritten or was rolled back',
  () => {
    const head = releasePlease('0.9.0')
    expect(successful('prepare')).toBe(`head=${head}\n`)
    git('switch', '-q', 'release')
    const advanced = commit('docs: advance', { 'README.md': 'docs' })
    git('switch', '-q', 'main')
    for (const moved of [advanced, git('rev-parse', 'main'), releasePlease('0.10.0')]) {
      git('push', '-qf', 'origin', `${moved}:refs/heads/${branch}`)
      expect(pinCommit(head)).toMatchObject({ status: 1 })
      expect(git('ls-remote', 'origin', branch)).toBe(`${moved}\trefs/heads/${branch}`)
    }
  },
  timeout,
)

it(
  'fails if GitHub did not sign the pin commit',
  () => {
    const head = releasePlease('0.9.0')
    successful('prepare')
    expect(pinCommit(head, { SIGNED: 'false' }).stderr).toContain('did not sign')
  },
  timeout,
)

it(
  'runs the action with the unpublished pin on the proposed merge and after a later engine change',
  () => {
    const cached = join(
      dir,
      'tool-cache/bomscan-image-sbom/bomscan-engine/0.9.0/bomscan-engine_0.9.0_linux_amd64.tar.gz',
    )
    releasePlease('0.9.0')
    const pinned = pinRelease()
    checkoutMerge(pinned)
    expect(runAction()).toMatchObject({ engine: null, status: 1 })
    successful('seed')
    expect(runAction()).toMatchObject({ engine: 'engine-one', status: 0 })

    // A feature branch from before the pin, with its own engine, takes the release from main.
    git('switch', '-q', '-c', 'feature', 'main')
    commit('feat: feature engine', { 'engine/feature.go': 'feature' })
    git('switch', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', 'release', pinned)
    commit('feat: later engine', { 'engine/engine.go': 'engine-two' })
    git('switch', '-q', 'feature')
    git('merge', '-q', '--no-ff', '-m', 'update branch', 'main')
    checkoutMerge('feature')
    rmSync(join(dir, 'tool-cache'), { recursive: true })
    successful('seed')
    expect(runAction()).toMatchObject({ engine: 'engine-one', status: 0 })

    writeFileSync(cached, 'corrupt')
    const corrupt = runAction()
    expect(corrupt).toMatchObject({ engine: null, status: 1 })
    expect(corrupt.stderr).toContain('releases/download/v0.9.0/bomscan-engine_0.9.0_linux_amd64')
  },
  timeout,
)

it(
  'leaves a published pin to the download and refuses to seed archives that miss the pin',
  () => {
    successful('seed')
    expect(existsSync(join(dir, 'tool-cache'))).toBe(false)
    writeFileSync(join(dir, 'releases'), '[]')
    expect(pinsCommand('seed').stderr).toContain('do not match')
    expect(existsSync(join(dir, 'tool-cache'))).toBe(false)
  },
  timeout,
)

it(
  'packs the same bytes from two checkouts with other timestamps and permissions',
  () => {
    const sums = ['2001-02-03', '2026-12-23'].map((date, index) => {
      const tree = join(dir, `tree-${String(index)}`)
      const out = join(dir, `sums-${String(index)}`)
      mkdirSync(out)
      cpSync(work, tree, { recursive: true })
      execFileSync('find', [tree, '-exec', 'touch', '-d', date, '{}', '+'])
      const pack = join(dir, 'pack.sh')
      writeFileSync(
        pack,
        `umask ${index === 0 ? '077' : '002'}\nbash scripts/engine-archives.sh "$@"\n`,
      )
      expect(run('bash', [pack, tree, '0.9.0', out])).toMatchObject({ status: 0 })
      return readFileSync(join(out, 'SHA256SUMS'), 'utf8')
    })
    expect(sums[0]).toBe(sums[1])
  },
  timeout,
)
