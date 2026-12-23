/*
 * Records the OSV advisories the matching tests replay. It stores the recorded GitHub fixtures'
 * lockfiles and image SBOMs the way the app does, matches them online against api.osv.dev with the
 * pinned osv-scanner, and keeps every vulnerability record the scanner returned. Before writing, it
 * checks that matching the same files against those records offline gives the same output.
 *
 *   bun scripts/record-advisories.ts [remediation]
 *
 * Without a set name it records `advisories.json` for the matching tests; `remediation`
 * records `remediation-advisories.json` for the remediation test's repositories.
 */
import { execFileSync } from 'node:child_process'
import { readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'

import { findingKey, findingsOf } from '../packages/matching/src/osv-findings.ts'
import { openDatabase } from '../server/database.ts'
import { matchInputs, storedRepositories } from '../server/findings.ts'
import { parseRecordings, replayGitHub } from '../server/github-replay.ts'
import { GitHub } from '../server/github.ts'
import { refreshImageInventories } from '../server/image-inventory.ts'
import { refreshLockfiles } from '../server/lockfile-collector.ts'
import { ecosystemsIn, recordsOf, writeAdvisoryDatabase } from '../server/osv-offline.ts'
import { matchFiles, OSV_SCANNER, provideOsvScanner } from '../server/osv-scanner.ts'
import { array, fields, parse } from '../shared/json.ts'

/** What the tests store; keep in step with server/findings.test.ts and remediation.test.ts. */
const sets = {
  advisories: {
    images: {
      branch: 'feat/plan-1-bomscan',
      recording: 'image-sboms.json',
      repository: 'Visorian/bomscan',
    },
    lockfiles: [
      {
        recording: 'lockfiles.json',
        repositories: [
          'antfu-collective/ni',
          'elysiajs/elysia',
          'junegunn/fzf',
          'anomalyco/opentui',
          'vitejs/create-vite-app',
        ],
      },
      {
        recording: 'refresh.json',
        repositories: ['darkroomengineering/satus', 'linxule/mcp-music-studio'],
      },
    ],
  },
  remediation: {
    images: null,
    lockfiles: [
      {
        recording: 'remediation.json',
        repositories: ['Visorian/diagram-canvas-skill', 'UQBITZ/example-nuxt'],
      },
    ],
  },
}
const [set = 'advisories'] = process.argv.slice(2)
if (set !== 'advisories' && set !== 'remediation') {
  process.stderr.write('Usage: bun scripts/record-advisories.ts [remediation]\n')
  process.exit(1)
}
const fixture = sets[set]

const token = 'replayed-personal-access-token'
const root = fileURLToPath(new URL('..', import.meta.url))
const fileName = set === 'advisories' ? 'advisories.json' : `${set}-advisories.json`
const output = fileURLToPath(new URL(`../server/fixtures/osv/${fileName}`, import.meta.url))

async function replayed(name: string): Promise<GitHub> {
  const text = await readFile(join(root, 'server', 'fixtures', 'github', name), 'utf8')
  return new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(parseRecordings(parse(text)), token),
  )
}

const scanner = await provideOsvScanner(join(root, '.data', 'tools'))
const scratch = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-record-advisories.XXXXXX'], {
  encoding: 'utf8',
}).trim()

try {
  const database = await openDatabase(join(scratch, 'bomscan.db'))
  try {
    // One recording after the other: both store into the same database connection.
    await fixture.lockfiles.reduce(async (previous, { recording, repositories }) => {
      await previous
      const github = await replayed(recording)
      await refreshLockfiles({ database, github, scanner }, repositories)
      github.close()
    }, Promise.resolve())
    if (fixture.images !== null) {
      const github = await replayed(fixture.images.recording)
      await refreshImageInventories(database, github, [fixture.images])
      github.close()
    }

    const recordedAt = new Date().toISOString()
    const runs = await Promise.all(
      (await storedRepositories(database)).map(async (repository) => {
        const files = await matchInputs(database, repository)
        return { files, online: await matchFiles(scanner, files), repository }
      }),
    )
    const combined = {
      results: runs.flatMap((run) => array(fields(run.online).get('results') ?? [])),
    }
    const records = recordsOf(combined)
    const ecosystems = ecosystemsIn(combined)
    await writeAdvisoryDatabase(join(scratch, 'osv'), records, ecosystems)
    const offline = { ...scanner, advisoryDatabase: join(scratch, 'osv') }
    const compared = await Promise.all(
      runs.map(async (run) => {
        const replay = await matchFiles(offline, run.files)
        if (isDeepStrictEqual(replay, run.online)) {
          process.stdout.write(`${run.repository}: ${run.files.length} files, same offline\n`)
          return null
        }
        // osv-scanner's local matcher can match more than api.osv.dev; record where it does.
        const online = new Set(keys(run.online))
        const local = new Set(keys(replay))
        const extra = [...local].filter((key) => !online.has(key))
        const missing = [...online].filter((key) => !local.has(key))
        if (missing.length > 0) {
          throw new Error(`${run.repository}: offline misses ${missing.join(', ')}.`)
        }
        process.stdout.write(`${run.repository}: offline also matches ${extra.join(', ')}\n`)
        return { offlineOnly: extra, repository: run.repository }
      }),
    )
    const differences = compared.filter((entry) => entry !== null)
    const text = `${JSON.stringify({ differences, ecosystems, recordedAt, records, scanner: OSV_SCANNER.version }, null, 2)}\n`
    await writeFile(output, text)
    process.stdout.write(`${fileName}: ${records.length} records, ${text.length} bytes\n`)
  } finally {
    await database.close()
  }
} finally {
  await rm(scratch, { force: true, recursive: true })
}

/** Each finding of an output as `<file> <advisory> <ecosystem> <name> <version>`. */
function keys(scan: unknown): string[] {
  return findingsOf(scan, (path) => ({ kind: 'lockfile', path, scope: null })).flatMap((finding) =>
    finding.locations.map((location) => `${location.path} ${findingKey(finding)}`),
  )
}
