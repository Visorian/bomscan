import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { dataDirectory } from '../server/data-dir.ts'
import { openDatabase } from '../server/database.ts'
import { listImportedTargets } from '../server/import-targets.ts'
import { array, fields, parse, string } from '../shared/json.ts'
import { parseImportArgs } from './import.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const scriptPath = join(root, 'scripts/import.ts')
const CLI_TIMEOUT = 30_000
const USAGE_ERROR = /Unknown argument|--target|--list and --delete|No arguments/u

let directory = ''

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'bomscan-import-cli-test-'))
})

afterEach(async () => {
  await rm(directory, { force: true, recursive: true })
})

async function runCli(
  args: readonly string[],
  options: { readonly dataDir: string; readonly stdin?: string },
): Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: root,
      env: { ...process.env, BOMSCAN_DATA_DIR: options.dataDir },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8')
    })
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8')
    })
    child.once('error', reject)
    child.once('close', (code) => {
      resolve({ code: code ?? 1, stderr, stdout })
    })
    if (options.stdin !== undefined) {
      child.stdin.write(options.stdin)
    }
    child.stdin.end()
  })
}

it('rejects invalid CLI argument combinations with usage errors', () => {
  expect(() => parseImportArgs([])).toThrow(USAGE_ERROR)
  expect(() => parseImportArgs(['--unknown'])).toThrow(USAGE_ERROR)
  expect(() => parseImportArgs(['--file', 'a.cdx.json'])).toThrow(USAGE_ERROR)
  expect(() => parseImportArgs(['--list', '--delete', 'foo'])).toThrow(USAGE_ERROR)
})

it('resolves BOMSCAN_DATA_DIR identically for CLI and server', () => {
  expect(dataDirectory('/repo', undefined)).toBe('/repo/.data')
  expect(dataDirectory('/repo', '')).toBe('/repo/.data')
  expect(dataDirectory('/repo', '/custom/data')).toBe('/custom/data')
})

it(
  'imports via --file and --manifest - (stdin), lists, deletes, and rejects invalid CLI flags with exit 2',
  async () => {
    const dataDir = join(directory, 'data')
    const cdxPath = join(directory, 'api.cdx.json')
    await writeFile(
      cdxPath,
      JSON.stringify({
        bomFormat: 'CycloneDX',
        components: [
          {
            name: 'stdlib',
            purl: 'pkg:golang/stdlib@go1.22.1',
            type: 'library',
            version: 'go1.22.1',
          },
        ],
        specVersion: '1.6',
      }),
    )

    // Invalid flag exits with status 2 (usage error).
    const bad = await runCli(['--bogus'], { dataDir })
    expect(bad.code).toBe(2)
    expect(bad.stderr).toContain('Unknown argument')

    // Import via --file --no-match with HTTP server stopped.
    const fromFile = await runCli(['--target', 'cli-file', '--file', cdxPath, '--no-match'], {
      dataDir,
    })
    expect(fromFile.code).toBe(0)
    expect(string(fields(fields(parse(fromFile.stdout)).get('target')).get('name'))).toBe(
      'cli-file',
    )

    // Import via --manifest - from stdin.
    const manifestJson = JSON.stringify({
      items: [{ file: cdxPath, service: 'from-stdin' }],
      match: false,
      target: 'cli-stdin',
    })
    const fromStdin = await runCli(['--manifest', '-'], { dataDir, stdin: manifestJson })
    expect(fromStdin.code).toBe(0)
    expect(string(fields(fields(parse(fromStdin.stdout)).get('target')).get('name'))).toBe(
      'cli-stdin',
    )

    // --list returns both imported targets.
    const listed = await runCli(['--list'], { dataDir })
    expect(listed.code).toBe(0)
    const names = array(fields(parse(listed.stdout)).get('targets')).map((entry) =>
      string(fields(entry).get('name')),
    )
    expect(names).toStrictEqual(['cli-file', 'cli-stdin'])

    // Verify the server opens the exact same SQLite database and sees both targets.
    const db = await openDatabase(`${dataDirectory(root, dataDir)}/bomscan.db`)
    try {
      const serverView = await listImportedTargets(db)
      expect(serverView.targets.map((entry) => entry.name)).toStrictEqual(['cli-file', 'cli-stdin'])
    } finally {
      await db.close()
    }

    // Non-regular manifest path (directory) exits with usage code 2.
    const badManifest = await runCli(['--manifest', directory], { dataDir })
    expect(badManifest.code).toBe(2)
    expect(badManifest.stderr).toContain('not a regular file')

    // --delete removes one target cleanly.
    const deleted = await runCli(['--delete', 'cli-file'], { dataDir })
    expect(deleted.code).toBe(0)
    const afterDelete = await runCli(['--list'], { dataDir })
    expect(afterDelete.code).toBe(0)
    const remaining = array(fields(parse(afterDelete.stdout)).get('targets')).map((entry) =>
      string(fields(entry).get('name')),
    )
    expect(remaining).toStrictEqual(['cli-stdin'])
  },
  CLI_TIMEOUT,
)
