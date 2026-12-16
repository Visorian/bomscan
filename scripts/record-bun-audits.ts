/*
 * Records Bun's remediation plans the remediation test replays. It stores the recorded GitHub
 * fixtures' bun.lock files and their context (workspace package.json files, bunfig.toml, patches)
 * the way the app does, then runs the app's own `bun audit --json` and
 * `bun audit fix --dry-run --json` on each, which read npm's advisory and registry endpoints.
 *
 *   nix run github:NixOS/nixpkgs/nixpkgs-unstable#bun -- scripts/record-bun-audits.ts
 *
 * The Bun is `BOMSCAN_BUN`, else the one running this script.
 */
import { execFileSync } from 'node:child_process'
import { readFile, rm, writeFile } from 'node:fs/promises'
import { join, posix } from 'node:path'
import { fileURLToPath } from 'node:url'

import { auditLockfile, provideBun } from '../server/bun-audit.ts'
import { openDatabase } from '../server/database.ts'
import { parseRecordings, replayGitHub } from '../server/github-replay.ts'
import { GitHub } from '../server/github.ts'
import { refreshLockfiles } from '../server/lockfile-collector.ts'
import { blobText, lockfileContext, repositorySnapshots } from '../server/lockfile-store.ts'
import { provideOsvScanner } from '../server/osv-scanner.ts'
import { parse } from '../shared/json.ts'

/** The bun.lock repositories the test plans; keep in step with server/remediation.test.ts. */
const fixture = [
  { recording: 'lockfiles.json', repositories: ['elysiajs/elysia', 'anomalyco/opentui'] },
  { recording: 'refresh.json', repositories: ['darkroomengineering/satus'] },
  {
    recording: 'remediation.json',
    repositories: ['Visorian/diagram-canvas-skill', 'UQBITZ/example-nuxt'],
  },
]

const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const output = fileURLToPath(new URL('../server/fixtures/bun/audits.json', import.meta.url))

async function replayed(name: string): Promise<GitHub> {
  const text = await readFile(join(root, 'server', 'fixtures', 'github', name), 'utf8')
  return new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(parseRecordings(parse(text)), token),
  )
}

const bun = await provideBun()
const scanner = await provideOsvScanner(join(root, '.data', 'tools'))
const scratch = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-record-audits.XXXXXX'], {
  encoding: 'utf8',
}).trim()

try {
  const database = await openDatabase(join(scratch, 'bomscan.db'))
  try {
    const audits: unknown[] = []
    // One after the other: the collector and Bun share the database and the network.
    await fixture.reduce(async (previous, { recording, repositories }) => {
      await previous
      const github = await replayed(recording)
      await refreshLockfiles({ database, github, scanner }, repositories)
      github.close()
      await repositories.reduce(async (done, repository) => {
        await done
        const snapshots = [...(await repositorySnapshots(database, repository)).values()].filter(
          (snapshot) => posix.basename(snapshot.path) === 'bun.lock' && snapshot.blobSha !== null,
        )
        await snapshots.reduce(async (ready, snapshot) => {
          await ready
          const blobSha = snapshot.blobSha ?? ''
          const content = (await blobText(database, blobSha)) ?? ''
          const context = await lockfileContext(database, repository, snapshot.path)
          const ranAt = Date.now()
          const result = await auditLockfile(bun, snapshot.path, content, context)
          audits.push({
            advisories: parse(result.advisories),
            blobSha,
            path: snapshot.path,
            plan: parse(result.plan),
            ranAt,
            repository,
          })
          process.stdout.write(`${repository} ${snapshot.path}: ${Date.now() - ranAt} ms\n`)
        }, Promise.resolve())
      }, Promise.resolve())
    }, Promise.resolve())
    const text = `${JSON.stringify({ audits, bun: bun.version }, null, 2)}\n`
    await writeFile(output, text)
    process.stdout.write(
      `audits.json: ${audits.length} plans by Bun ${bun.version}, ${text.length} bytes\n`,
    )
  } finally {
    await database.close()
  }
} finally {
  await rm(scratch, { force: true, recursive: true })
}
