import { chmod, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { expect, it } from 'vitest'

import {
  collectInventory,
  collectInventoryBatch,
  engineEnvironment,
  parseReceipt,
} from './engine.ts'

// The real engine builds three times, including a cold base image pull.
const E2E_TIMEOUT = 300_000
const root = fileURLToPath(new URL('..', import.meta.url))

async function openDirectories(path: string): Promise<void> {
  await chmod(path, 0o700)
  const entries = await readdir(path, { withFileTypes: true })
  await Promise.all(
    entries
      .filter((entry) => entry.isDirectory())
      .map(async (entry) => {
        await openDirectories(join(path, entry.name))
      }),
  )
}

/** The fields of a receipt that name what it inventories, and an SBOM entry to replace. */
interface ReceiptSubject {
  readonly filesystemDigest?: string
  readonly imageDigest?: string
  readonly reference?: string
  readonly sbom?: { readonly cached: boolean; readonly file: string; readonly sha256: string }
}

/** Removes a fixture the engine wrote into, opening the mode-000 work directories overlayfs makes. */
async function removeFixture(directory: string): Promise<void> {
  await openDirectories(directory)
  await rm(directory, { force: true, recursive: true })
}

it('preserves registry authentication, cache and transport settings for the engine', () => {
  const settings = {
    DOCKER_CONFIG: '/registry/config',
    HTTPS_PROXY: 'http://proxy.invalid:8080',
    REGISTRY_AUTH_FILE: '/registry/auth.json',
    SSL_CERT_FILE: '/certificates/ca.pem',
    XDG_CACHE_HOME: '/cache',
    XDG_RUNTIME_DIR: '/runtime',
  }
  const previous = Object.fromEntries(
    Object.keys(settings).map((name) => [name, process.env[name]]),
  )
  try {
    Object.assign(process.env, settings)
    expect(engineEnvironment()).toMatchObject(settings)
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) {
        Reflect.deleteProperty(process.env, name)
      } else {
        process.env[name] = value
      }
    }
  }
})

it('keeps reconstructed and published subjects distinct', () => {
  const base = {
    platform: { architecture: 'amd64', os: 'linux' },
    sbom: { cached: false, file: 'sbom.cdx.json', sha256: 'a'.repeat(64) },
    schemaVersion: 'bomscan.receipt/v1',
  }
  const receipt = (subject: ReceiptSubject): string => JSON.stringify({ ...base, ...subject })
  const filesystemDigest = `sha256:${'b'.repeat(64)}`
  const imageDigest = `sha256:${'c'.repeat(64)}`
  expect(parseReceipt(receipt({ filesystemDigest })).kind).toBe('build')
  expect(
    parseReceipt(receipt({ imageDigest, reference: `registry.example/project@${imageDigest}` }))
      .kind,
  ).toBe('image')
  expect(() => parseReceipt(receipt({ filesystemDigest, imageDigest }))).toThrow(
    'ambiguous inventory subject',
  )
  expect(() =>
    parseReceipt(receipt({ filesystemDigest, sbom: { ...base.sbom, file: '../another.json' } })),
  ).toThrow('invalid receipt')
})

it('limits browser guest builds to one target and one stage while preserving host settings', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'bomscan-engine-arguments-'))
  try {
    const executable = join(directory, 'probe')
    await writeFile(
      executable,
      `#!/bin/sh
printf '%s\\n' "$@" > "$0.args"
if [ "$1" = build-batch ]; then
  cat "$3" > "$0.manifest"
  echo '{"event":"start","index":0,"id":"api"}'
fi
exit 1
`,
      { mode: 0o755 },
    )
    const engine = { cache: directory, executable, syft: '', timeout: 5000 }
    const started: number[] = []
    const browser = {
      ...engine,
      onTarget: (index: number) => {
        started.push(index)
      },
      browserGuest: {
        distro: { image: 'debian', sha256: 'a'.repeat(64) },
        kernel: { sha256: 'b'.repeat(64) },
        name: 'unkernel' as const,
        sdk: { version: '0.2.0' },
      },
    }
    const target = {
      context: directory,
      dockerfile: 'Dockerfile',
      id: 'api',
      output: join(directory, 'out'),
      stageConcurrency: 4,
    }
    const batch = { manifestPath: join(directory, 'batch.json'), targets: [target] }
    const args = async (): Promise<string> => await readFile(`${executable}.args`, 'utf8')
    const manifest = async (): Promise<string> => await readFile(`${executable}.manifest`, 'utf8')

    await expect(
      collectInventory(
        {
          output: target.output,
          source: { context: directory, dockerfile: 'Dockerfile', kind: 'build' },
        },
        browser,
      ),
    ).rejects.toThrow('status 1')
    await expect(args()).resolves.toContain('--stage-concurrency\n1\n')
    await expect(collectInventoryBatch(batch, browser)).rejects.toThrow('status 1')
    await expect(args()).resolves.toContain('--stage-concurrency\n1\n')
    await expect(args()).resolves.toContain('--target-concurrency\n1\n')
    await expect(manifest()).resolves.not.toContain('stageConcurrency')
    expect(started).toStrictEqual([0])

    await expect(collectInventoryBatch(batch, engine)).rejects.toThrow('status 1')
    await expect(args()).resolves.not.toContain('-concurrency')
    await expect(manifest()).resolves.toContain('"stageConcurrency": 4')
  } finally {
    await removeFixture(directory)
  }
})

it.skipIf(process.env['BOMSCAN_E2E'] !== '1')(
  'real collection through the engine reuses exact bytes and invalidates changed output',
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'bomscan-engine-test-'))
    try {
      await writeFile(
        join(directory, 'Dockerfile'),
        'FROM scratch AS production\nCOPY package.json /app/node_modules/bomscan-runtime-fixture/package.json\n',
      )
      await writeFile(
        join(directory, 'package.json'),
        '{"name":"bomscan-runtime-fixture","version":"1.2.3"}\n',
      )
      const paths = {
        cache: join(directory, 'cache'),
        executable: process.env['BOMSCAN_ENGINE_PATH'] ?? join(root, 'engine/bin/bomscan-engine'),
        syft: process.env['BOMSCAN_SYFT_PATH'] ?? join(root, '.tools/syft'),
        timeout: E2E_TIMEOUT,
      }
      const source = {
        context: directory,
        dockerfile: 'Dockerfile',
        kind: 'build',
        target: 'production',
      } as const
      const first = await collectInventory({ output: join(directory, 'first'), source }, paths)
      expect(first.receipt.sbom.cached).toBe(false)
      expect(first.receipt.kind).toBe('build')
      const second = await collectInventory({ output: join(directory, 'second'), source }, paths)
      expect(second.receipt.sbom.cached).toBe(true)
      expect(second.receipt.sbom.sha256).toBe(first.receipt.sbom.sha256)
      await writeFile(
        join(directory, 'package.json'),
        '{"name":"bomscan-runtime-fixture","version":"1.2.4"}\n',
      )
      const changed = await collectInventory({ output: join(directory, 'changed'), source }, paths)
      expect(changed.receipt.sbom.cached).toBe(false)
      if (first.receipt.kind !== 'build' || changed.receipt.kind !== 'build') {
        throw new Error('Expected reconstructed build inventories.')
      }
      expect(changed.receipt.filesystemDigest).not.toBe(first.receipt.filesystemDigest)
      expect(changed.document).toContain('pkg:npm/bomscan-runtime-fixture@1.2.4')
    } finally {
      await removeFixture(directory)
    }
  },
  E2E_TIMEOUT,
)

it.skipIf(process.env['BOMSCAN_E2E'] !== '1')(
  'real batch collection matches serial digests and attributes per-target failures',
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'bomscan-engine-batch-test-'))
    try {
      await writeFile(
        join(directory, 'Dockerfile.a'),
        'FROM scratch AS production\nCOPY a.json /app/node_modules/batch-a/package.json\n',
      )
      await writeFile(
        join(directory, 'Dockerfile.b'),
        'FROM scratch AS production\nCOPY b.json /app/node_modules/batch-b/package.json\n',
      )
      await writeFile(join(directory, 'a.json'), '{"name":"batch-a","version":"1.0.0"}\n')
      await writeFile(join(directory, 'b.json'), '{"name":"batch-b","version":"2.0.0"}\n')
      const paths = {
        cache: join(directory, 'cache'),
        executable: process.env['BOMSCAN_ENGINE_PATH'] ?? join(root, 'engine/bin/bomscan-engine'),
        syft: process.env['BOMSCAN_SYFT_PATH'] ?? join(root, '.tools/syft'),
        timeout: E2E_TIMEOUT,
      }
      const serialA = await collectInventory(
        {
          output: join(directory, 'serial-a'),
          source: { context: directory, dockerfile: 'Dockerfile.a', kind: 'build' },
        },
        paths,
      )
      const serialB = await collectInventory(
        {
          output: join(directory, 'serial-b'),
          source: { context: directory, dockerfile: 'Dockerfile.b', kind: 'build' },
        },
        paths,
      )
      const [batchA, batchB] = await collectInventoryBatch(
        {
          manifestPath: join(directory, 'batch-manifest.json'),
          privateContexts: [directory],
          targets: [
            {
              context: directory,
              dockerfile: 'Dockerfile.a',
              id: 'Dockerfile.a',
              output: join(directory, 'batch-a'),
            },
            {
              context: directory,
              dockerfile: 'Dockerfile.b',
              id: 'Dockerfile.b',
              output: join(directory, 'batch-b'),
            },
          ],
        },
        paths,
      )
      if (
        serialA.receipt.kind !== 'build' ||
        serialB.receipt.kind !== 'build' ||
        batchA?.receipt.kind !== 'build' ||
        batchB?.receipt.kind !== 'build'
      ) {
        throw new Error('Expected reconstructed build inventories.')
      }
      expect(batchA.receipt.filesystemDigest).toBe(serialA.receipt.filesystemDigest)
      expect(batchB.receipt.filesystemDigest).toBe(serialB.receipt.filesystemDigest)
      expect(batchA.document).toContain('pkg:npm/batch-a@1.0.0')
      expect(batchB.document).toContain('pkg:npm/batch-b@2.0.0')
    } finally {
      await removeFixture(directory)
    }
  },
  E2E_TIMEOUT,
)
