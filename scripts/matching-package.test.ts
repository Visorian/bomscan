import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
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
 * The tarball a release publishes, installed in projects outside the repository. Its findings must
 * equal those the server stores for the same recorded SBOMs and advisories.
 */
const root = fileURLToPath(new URL('..', import.meta.url))
const tarball = 'visorian-bomscan-matching-1.2.3.tgz'
const DEPENDENCIES = /dependencies/iu
const timeout = 120_000
let dir = ''

function run(command: string, args: readonly string[], cwd: string, input?: string): string {
  return execFileSync(command, args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, npm_config_cache: join(dir, 'npm') },
    input,
    maxBuffer: 64 * 1024 * 1024,
  })
}

function project(name: string): string {
  const path = join(dir, name)
  mkdirSync(path)
  writeFileSync(join(path, 'package.json'), '{"private":true,"type":"module"}')
  copyFileSync(join(root, 'scripts/fixtures/matching-consumer.ts'), join(path, 'consumer.ts'))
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
  run('bash', [join(root, 'scripts/matching-package.sh'), root, '1.2.3', dir], root)
}, timeout)

afterAll(async () => {
  await rm(dir, { force: true, recursive: true })
})

it(
  'packs only the compiled package and its manifest, and the same bytes each time',
  () => {
    const files = run('tar', ['-tzf', tarball], dir)
      .split('\n')
      .filter((path) => path !== '' && !path.endsWith('/'))
    expect(files.filter((path) => !path.startsWith('package/dist/'))).toStrictEqual([
      'package/LICENSE',
      'package/README.md',
      'package/package.json',
    ])
    expect(files).toContain('package/dist/index.d.ts')
    expect(files.filter((path) => path.includes('test'))).toStrictEqual([])
    const manifest = fields(parse(run('tar', ['-xzOf', tarball, 'package/package.json'], dir)))
    expect(manifest.get('version')).toBe('1.2.3')
    expect(
      [...manifest.keys()].filter((key) => key === 'private' || DEPENDENCIES.test(key)),
    ).toStrictEqual([])

    const packed = readFileSync(join(dir, tarball))
    run('bash', [join(root, 'scripts/matching-package.sh'), root, '1.2.3', dir], root)
    expect(readFileSync(join(dir, tarball)).equals(packed)).toBe(true)
  },
  timeout,
)

it(
  'gives the findings of the server in a new project under Bun and Node.js, with types',
  async () => {
    const repository = 'example/packed'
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
      array(advisories.get('ecosystems')).map((name) => string(name)),
    )
    const scanner = {
      ...(await provideOsvScanner(join(root, '.data', 'tools'))),
      advisoryDatabase,
      nodeAdvisories: async () => await Promise.resolve(advisory === null ? [] : [advisory]),
    }
    const database = await openDatabase(join(dir, 'bomscan.db'))
    try {
      await saveInventory(
        database,
        { branch: 'main', repository },
        parseArtifact(repository, 1, recorded('artifacts/bomscan-sboms.json')),
      )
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

      const bun = project('bun')
      run('bun', ['add', `../${tarball}`], bun)
      const npm = project('npm')
      run('npm', ['install', '--offline', '--no-audit', '--no-fund', `../${tarball}`], npm)
      const output = run('node', ['consumer.ts'], npm, input)
      expect(run('bun', ['consumer.ts'], bun, input)).toBe(output)

      const result = fields(parse(output))
      const packed = array(result.get('findings')).map((value) => {
        const finding = fields(value)
        return `${string(finding.get('key'))} ${string(finding.get('severity'))} ${locations(finding.get('locations'))}`
      })
      expect(packed.toSorted()).toStrictEqual(
        findings
          .map(
            (finding) =>
              `${findingKey(finding)} ${finding.severity} ${locations(finding.locations)}`,
          )
          .toSorted(),
      )
      expect(packed).toContain('CVE-2026-143945 Node.js node 24.22.3 unknown node')
      expect(result.get('unmatched')).toStrictEqual(state.summary?.unresolved)
      expect(result.get('normalized')).toStrictEqual(files.map(({ content }) => parse(content)))
      expect(array(result.get('runtimes'))).toHaveLength(extractNodeRuntimes(images).length)

      // The types compile for a strict project that checks its libraries too.
      run(
        join(root, 'node_modules/.bin/tsc'),
        [
          '--ignoreConfig',
          '--noEmit',
          '--strict',
          '--exactOptionalPropertyTypes',
          '--skipLibCheck',
          'false',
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
        npm,
      )
    } finally {
      await database.close()
    }
  },
  timeout,
)
