import { execFileSync } from 'node:child_process'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { engineVersion, sourceVersion } from './engine-version.ts'

let repoDir = ''

function git(...args: readonly string[]): string {
  return execFileSync('git', args, { cwd: repoDir, encoding: 'utf8' }).trim()
}

async function write(path: string, content = `${path}\n`): Promise<void> {
  await mkdir(dirname(join(repoDir, path)), { recursive: true })
  await writeFile(join(repoDir, path), content)
}

/** Commits a new file at `path` and returns the commit's abbreviated hash. */
async function commit(path: string): Promise<string> {
  await write(path)
  git('add', path)
  git('commit', '-m', path)
  return git('rev-parse', '--short', 'HEAD')
}

beforeEach(async () => {
  repoDir = await mkdtemp(join(tmpdir(), 'bomscan-engine-version-test-'))
  git('init', '-b', 'main')
  git('config', 'user.name', 'Test User')
  git('config', 'user.email', 'test@example.com')
  git('config', 'commit.gpgSign', 'false')
  git('config', 'tag.gpgSign', 'false')
  await write('.gitignore', 'engine/bin/\n')
  git('add', '.gitignore')
  await commit('engine/main.go')
  git('tag', '-a', 'v0.4.0', '-m', 'Release v0.4.0')
})

afterEach(async () => {
  await rm(repoDir, { force: true, recursive: true })
})

it('stamps the tag without its v at a release tag', () => {
  git('tag', 'not-a-release')

  expect(engineVersion(repoDir)).toBe('0.4.0')
})

it('keeps the version across commits that change nothing under engine/', async () => {
  await commit('docs/releases.md')
  const last = await commit('engine-vm/src/index.ts')

  expect(engineVersion(repoDir)).toBe('0.4.0')
  expect(sourceVersion(repoDir, '.')).toBe(`0.4.0-2-g${last}`)
})

it('counts only commits under engine/ and names the last of them', async () => {
  const first = await commit('engine/a.go')
  expect(engineVersion(repoDir)).toBe(`0.4.0-1-g${first}`)

  await commit('docs/a.md')
  const second = await commit('engine/b.go')
  await commit('docs/b.md')
  expect(engineVersion(repoDir)).toBe(`0.4.0-2-g${second}`)
})

it('marks tracked and untracked changes under engine/ as dirty', async () => {
  await write('engine/main.go', 'changed\n')
  expect(engineVersion(repoDir)).toBe('0.4.0-dirty')

  git('checkout', '--', 'engine/main.go')
  await write('engine/new.go')
  expect(engineVersion(repoDir)).toBe('0.4.0-dirty')
})

it('ignores changes outside engine/ and files Git ignores under it', async () => {
  await write('notes.txt')
  await write('engine/bin/bomscan-engine')

  expect(engineVersion(repoDir)).toBe('0.4.0')
})

it('stamps 0.0.0-dev without a release tag or without Git metadata', async () => {
  // An exported source tree inside another tagged repository has no Git metadata of its own.
  const exported = join(repoDir, 'export')
  await mkdir(exported)
  expect(engineVersion(exported)).toBe('0.0.0-dev')

  git('tag', '-d', 'v0.4.0')
  git('tag', 'not-a-release')
  expect(engineVersion(repoDir)).toBe('0.0.0-dev')
})
