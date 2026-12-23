import { execFileSync } from 'node:child_process'
import { cpSync, readFileSync, writeFileSync } from 'node:fs'
import { rm } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { extractNodeRuntimes, findingKey, parseMitreCve } from '@visorian/bomscan-matching'
import { afterAll, beforeAll, expect, it } from 'vitest'

import { openDatabase } from '../server/database.ts'
import { matchInputs, matchRepository, repositoryFindings } from '../server/findings.ts'
import { parseArtifact } from '../server/image-artifacts.ts'
import { imageInventory, saveInventory, storedSbom } from '../server/image-inventory.ts'
import { writeAdvisoryDatabase } from '../server/osv-offline.ts'
import { matchFiles, provideOsvScanner } from '../server/osv-scanner.ts'
import { array, fields, parse, string } from '../shared/json.ts'

/*
 * A project outside the repository that imports the package's source from a checkout, with nothing
 * installed. Its findings must equal those the server stores for the same recorded SBOMs and
 * advisories.
 */
const root = fileURLToPath(new URL('..', import.meta.url))
const timeout = 120_000
let dir = ''

function run(command: string, args: readonly string[], cwd: string, input?: string): string {
  return execFileSync(command, args, {
    cwd,
    encoding: 'utf8',
    input,
    maxBuffer: 64 * 1024 * 1024,
  })
}

/** A project with only the package and the root configuration of a checkout in `vendor/bomscan`. */
function project(): string {
  const path = join(dir, 'app')
  for (const file of ['package.json', 'tsconfig.json', 'packages/matching']) {
    cpSync(join(root, file), join(path, 'vendor/bomscan', file), { recursive: true })
  }
  writeFileSync(join(path, 'package.json'), '{"private":true,"type":"module"}')
  const consumer = readFileSync(join(root, 'scripts/fixtures/matching-consumer.ts'), 'utf8')
  writeFileSync(
    join(path, 'consumer.ts'),
    consumer.replaceAll('../../packages/', './vendor/bomscan/packages/'),
  )
  return path
}

function recorded(path: string): unknown {
  return parse(readFileSync(join(root, 'server/fixtures', path), 'utf8'))
}

function locations(value: unknown): string {
  return array(value)
    .map((entry) => string(fields(entry).get('path')))
    .toSorted()
    .join(',')
}

beforeAll(() => {
  dir = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-matching-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
})

afterAll(async () => {
  await rm(dir, { force: true, recursive: true })
})

it(
  'gives the findings of the server from a checkout under Bun and Node.js, with types',
  async () => {
    const repository = 'example/checkout'
    const advisories = fields(recorded('osv/advisories.json'))
    const cve = {
      containers: {
        cna: {
          affected: [
            {
              product: 'node',
              vendor: 'nodejs',
              versions: [{ lessThan: '99.0.0', status: 'affected', version: '24.0.0' }],
            },
          ],
        },
      },
      cveMetadata: { cveId: 'CVE-2026-143945', state: 'PUBLISHED' },
    }
    const advisory = parseMitreCve(cve)
    const advisoryDatabase = join(dir, 'osv')
    await writeAdvisoryDatabase(
      advisoryDatabase,
      array(advisories.get('records')),
      // The recording has no BellSoft advisories, but the scanner needs a database to match them.
      [
        ...array(advisories.get('ecosystems')).map((name) => string(name)),
        'BellSoft Hardened Containers',
      ],
    )
    const scanner = {
      ...(await provideOsvScanner(join(root, '.data', 'tools'))),
      advisoryDatabase,
      nodeAdvisories: async () => await Promise.resolve(advisory === null ? [] : [advisory]),
    }
    const database = await openDatabase(join(dir, 'bomscan.db'))
    try {
      const artifact = parseArtifact(repository, 1, recorded('artifacts/bomscan-sboms.json'))
      // OSV has no ecosystem for this component. The recorded SBOMs hold none that stay unmatched.
      array(fields(artifact.images[0]?.sbom).get('components')).push({
        name: 'busybox',
        purl: 'pkg:generic/busybox@1.37.0',
        type: 'application',
        version: '1.37.0',
      })
      await saveInventory(database, { branch: 'main', repository }, artifact)
      const state = await matchRepository(database, scanner, repository)
      expect(state.error).toBeNull()
      const { findings } = await repositoryFindings(database, repository)
      const files = await matchInputs(database, repository)
      const { inventory } = await imageInventory(database, repository)
      const images = await Promise.all(
        (inventory?.images ?? []).map(async ({ service }, index) => ({
          path: files[index]?.path ?? '',
          sbom: await storedSbom(database, repository, service),
          service,
        })),
      )
      const input = JSON.stringify({ cve, images, osv: await matchFiles(scanner, files) })

      const app = project()
      const output = run('node', ['consumer.ts'], app, input)
      expect(run('bun', ['consumer.ts'], app, input)).toBe(output)

      const result = fields(parse(output))
      const matched = array(result.get('findings')).map((value) => {
        const finding = fields(value)
        return `${string(finding.get('key'))} ${string(finding.get('severity'))} ${locations(finding.get('locations'))}`
      })
      expect(matched.toSorted()).toStrictEqual(
        findings
          .map(
            (finding) =>
              `${findingKey(finding)} ${finding.severity} ${locations(finding.locations)}`,
          )
          .toSorted(),
      )
      expect(matched).toContain('CVE-2026-143945 Node.js node 24.22.3 unknown node')
      expect(array(result.get('unmatched'))).toHaveLength(1)
      expect(result.get('unmatched')).toStrictEqual(state.summary?.unresolved)
      expect(result.get('normalized')).toStrictEqual(files.map(({ content }) => parse(content)))
      expect(array(result.get('runtimes'))).toHaveLength(extractNodeRuntimes(images).length)

      // The source compiles in a strict project that has only the types of Node.js.
      run(
        join(root, 'node_modules/.bin/tsc'),
        [
          '--ignoreConfig',
          '--noEmit',
          '--strict',
          '--exactOptionalPropertyTypes',
          '--allowImportingTsExtensions',
          '--target',
          'ES2023',
          '--lib',
          'ES2023',
          '--module',
          'NodeNext',
          '--types',
          'node',
          '--typeRoots',
          join(root, 'node_modules/@types'),
          'consumer.ts',
        ],
        app,
      )
    } finally {
      await database.close()
    }
  },
  timeout,
)
