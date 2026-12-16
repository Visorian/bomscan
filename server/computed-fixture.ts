/*
 * A local Git repository the computed-SBOM tests and their recording build: a scratch stage that
 * ships the manifest of brace-expansion 1.1.11, which OSV lists advisories for, tagged `v1.2.3`.
 * Fixed dates and identities give its first commit the same SHA every time, and the user's Git
 * configuration is left out, so nothing signs or rewrites it.
 */
import { execFile } from 'node:child_process'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { userInfo } from 'node:os'
import { dirname, join } from 'node:path'

const DOCKERFILE = `FROM scratch AS production
COPY package.json /app/node_modules/brace-expansion/package.json
`
const MANIFEST = '{"name":"brace-expansion","version":"1.1.11"}\n'
const TAG = 'v1.2.3'
const DATE = '2026-11-17T00:00:00Z'

const environment = {
  ...process.env,
  GIT_AUTHOR_DATE: DATE,
  GIT_AUTHOR_EMAIL: 'fixture@bomscan.invalid',
  GIT_AUTHOR_NAME: 'bomscan fixture',
  GIT_COMMITTER_DATE: DATE,
  GIT_COMMITTER_EMAIL: 'fixture@bomscan.invalid',
  GIT_COMMITTER_NAME: 'bomscan fixture',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

async function git(directory: string, ...args: string[]): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    execFile('git', args, { cwd: directory, env: environment }, (error, stdout, stderr) => {
      if (error === null) {
        resolve(stdout.trim())
      } else {
        reject(new Error(`git ${args.join(' ')}: ${stderr}`, { cause: error }))
      }
    })
  })
}

/** Creates the fixture repository in `directory` and answers its tagged commit. */
async function createFixtureRepository(directory: string): Promise<string> {
  await mkdir(directory, { recursive: true })
  await git(directory, 'init', '--quiet', '--initial-branch=main')
  await writeFile(join(directory, 'Dockerfile'), DOCKERFILE)
  await writeFile(join(directory, 'package.json'), MANIFEST)
  await git(directory, 'add', 'Dockerfile', 'package.json')
  await git(directory, 'commit', '--quiet', '--message', 'Ship brace-expansion')
  await git(directory, 'tag', '--annotate', TAG, '--message', TAG)
  return await git(directory, 'rev-parse', 'HEAD')
}

/** Commits another file to the fixture repository and answers the new commit. */
async function commitFile(directory: string, path: string, content: string): Promise<string> {
  await mkdir(dirname(join(directory, path)), { recursive: true })
  await writeFile(join(directory, path), content)
  await git(directory, 'add', path)
  await git(directory, 'commit', '--quiet', '--message', `Add ${path}`)
  return await git(directory, 'rev-parse', 'HEAD')
}

/** The user's subordinate range in `/etc/subuid` or `/etc/subgid`, as `start:count`. */
async function subordinate(file: string): Promise<string> {
  const { username, uid } = userInfo()
  const line = (await readFile(file, 'utf8'))
    .split('\n')
    .find((entry) => [username, String(uid)].includes(entry.slice(0, entry.indexOf(':'))))
  if (line === undefined) {
    throw new Error(`No subordinate IDs for ${username} in ${file}.`)
  }
  return line.slice(line.indexOf(':') + 1)
}

/**
 * Removes a scratch directory with an engine cache. Its snapshots hold files owned by subordinate
 * IDs and mode-000 overlayfs work directories, so it is removed as root of a user namespace with the
 * builder's mapping.
 */
async function removeScratch(directory: string): Promise<void> {
  const [users, groups] = await Promise.all([
    subordinate('/etc/subuid'),
    subordinate('/etc/subgid'),
  ])
  await new Promise<void>((resolve, reject) => {
    execFile(
      'unshare',
      [
        '--map-root-user',
        `--map-users=1:${users}`,
        `--map-groups=1:${groups}`,
        '--',
        'rm',
        '-rf',
        '--',
        directory,
      ],
      (error, _stdout, stderr) => {
        if (error === null) {
          resolve()
        } else {
          reject(new Error(`Removing ${directory} failed: ${stderr}`, { cause: error }))
        }
      },
    )
  })
}

export { commitFile, createFixtureRepository, removeScratch, TAG }
