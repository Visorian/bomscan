import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { beforeAll, beforeEach, expect, it, vi } from 'vitest'

import { parseFindingsFeed } from '../shared/findings-model.ts'
import { importStorageKey } from '../shared/import-keys.ts'
import { array, fields, string } from '../shared/json.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import type { Services } from './api.ts'
import { engineFromEnvironment, runtimeChoice } from './computed-engine.ts'
import { openDatabase } from './database.ts'
import { findingsFeed } from './findings-feed.ts'
import { matchRepository, repositoryFindings } from './findings.ts'
import { GitHubConnector } from './github-connect.ts'
import { application } from './http.ts'
import { IMPORTED, SBOMS } from './image-artifacts.ts'
import { imageInventory, saveInventory, storedSbom } from './image-inventory.ts'
import {
  deleteImportedTarget,
  importTarget,
  listImportedTargets,
  readBoundedTextFile,
  validateTargetName,
} from './import-targets.ts'
import type { OciSbomRunner } from './import-targets.ts'
import { inventoryOverview, inventorySearch } from './inventory-api.ts'
import { migrations } from './migrations.ts'
import { writeAdvisoryDatabase } from './osv-offline.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { refresh, Refresher } from './refresh.ts'
import { pruneRepositories } from './repository-store.ts'
import { createSettingsService } from './settings.ts'

const emptySelection: RepositorySelection = { owners: [], repositories: [] }

const root = fileURLToPath(new URL('..', import.meta.url))
const SCANNER_TIMEOUT = 60_000
const E2E_TIMEOUT = 120_000
const DUPLICATE_SERVICE_ERROR = /Duplicate service/u
const INVALID_TARGET_ERROR = /Target name|Invalid target name/u
const ENOENT_ERROR = /ENOENT/u

const GO_STDLIB_ADVISORY = {
  affected: [
    {
      package: { ecosystem: 'Go', name: 'stdlib' },
      ranges: [
        {
          events: [{ introduced: '0' }, { fixed: '1.22.5' }],
          type: 'SEMVER',
        },
      ],
    },
  ],
  aliases: ['CVE-2024-99999'],
  database_specific: { severity: 'HIGH' },
  id: 'GO-2024-9999',
  modified: '2026-01-01T00:00:00Z',
  published: '2024-07-01T00:00:00Z',
  schema_version: '1.6.0',
  summary: 'Test Go stdlib vulnerability for import-targets',
}

const NPM_ADVISORY = {
  affected: [
    {
      package: { ecosystem: 'npm', name: 'demo-vuln-pkg' },
      ranges: [
        {
          events: [{ introduced: '0' }, { fixed: '2.0.0' }],
          type: 'SEMVER',
        },
      ],
    },
  ],
  aliases: ['CVE-2025-88888'],
  database_specific: { severity: 'CRITICAL' },
  id: 'GHSA-xxxx-yyyy-zzzz',
  modified: '2026-01-01T00:00:00Z',
  published: '2025-01-01T00:00:00Z',
  schema_version: '1.6.0',
  summary: 'Test npm vulnerability for import-targets',
}

let baseScanner: OsvScanner
let directory = ''
let database: Database
let offlineScanner: OsvScanner

beforeAll(async () => {
  baseScanner = await provideOsvScanner(join(root, '.data', 'tools'))
}, 300_000)

beforeEach(async ({ onTestFinished }) => {
  directory = await mkdtemp(join(tmpdir(), 'bomscan-imports-test-'))
  onTestFinished(async () => {
    await rm(directory, { force: true, maxRetries: 3, recursive: true })
  }, 60_000)
  database = await openDatabase(join(directory, 'bomscan.db'))
  onTestFinished(async () => {
    vi.unstubAllEnvs()
    await database.close()
  }, 60_000)
  const advisoryDir = join(directory, 'osv-db')
  await writeAdvisoryDatabase(advisoryDir, [GO_STDLIB_ADVISORY, NPM_ADVISORY], ['Go', 'npm'])
  offlineScanner = { ...baseScanner, advisoryDatabase: advisoryDir }
}, 60_000)

function stubEngine() {
  return {
    cache: join(directory, 'cache'),
    executable: join(root, 'engine/bin/bomscan-engine'),
    syft: '/nonexistent/syft',
    syftPin: join(root, 'tools/syft.json'),
    timeout: 60_000,
  }
}

async function closeServer(server: Server): Promise<void> {
  server.closeAllConnections()
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve()
    })
  })
}

function sampleCycloneDx(components: readonly Record<string, unknown>[]) {
  return {
    bomFormat: 'CycloneDX',
    components,
    specVersion: '1.6',
  }
}

/** An image of a bomscan.sboms/v1 bundle, with an empty SBOM. */
function bundleImage(service: string) {
  return {
    digest: `sha256:${'a'.repeat(64)}`,
    reference: `registry.example/app/${service}:1.0`,
    sbom: sampleCycloneDx([]),
    service,
  }
}

it('applies migration v11 on both fresh and pre-existing v10 databases', async () => {
  const v10Path = join(directory, 'v10.db')
  const v10Migrations = migrations.filter((migration) => migration.version <= 10)
  const v10Db = await openDatabase(v10Path, v10Migrations)
  // As a v10 build stored it: `image_inventories` still had its `osv` column then.
  await v10Db.run(
    'INSERT INTO image_inventories VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL)',
    'acme/existing',
    'main',
    SBOMS,
    42,
    1_700_000_000_000,
  )
  await v10Db.close()

  const upgraded = await openDatabase(v10Path)
  try {
    const versionRow: unknown = await upgraded.get('SELECT max(version) AS v FROM schema_version')
    expect(fields(versionRow).get('v')).toBe(migrations.at(-1)?.version)
    const tableRow: unknown = await upgraded.get(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'imported_targets'",
    )
    expect(fields(tableRow).get('name')).toBe('imported_targets')
    // Existing v10 inventory survives untouched.
    const existing = await imageInventory(upgraded, 'acme/existing')
    expect(existing.inventory?.artifactId).toBe(42)
  } finally {
    await upgraded.close()
  }
})

const SIZE_LIMIT_ERROR = /exceeds the 16-byte limit/u
const NOT_REGULAR_FILE_ERROR = /not a regular file/u

it('enforces single-open byte limits and regular-file checks in readBoundedTextFile', async () => {
  const exactPath = join(directory, 'exact.json')
  const bigPath = join(directory, 'big.json')
  await writeFile(exactPath, '0123456789abcdef')
  await writeFile(bigPath, '0123456789abcdefX')
  await expect(readBoundedTextFile(exactPath, 16, 'Test')).resolves.toBe('0123456789abcdef')
  await expect(readBoundedTextFile(bigPath, 16, 'Test')).rejects.toThrow(SIZE_LIMIT_ERROR)
  await expect(readBoundedTextFile(directory, 16, 'Test')).rejects.toThrow(NOT_REGULAR_FILE_ERROR)
})

it('validates target names strictly', () => {
  expect(validateTargetName('acme/platform-1.2_rc')).toBe('acme/platform-1.2_rc')
  for (const invalid of [
    '',
    'UpperCase',
    '../escape',
    'a//b',
    'a/',
    'import:foo',
    'has space',
    '-leading-dash',
  ]) {
    expect(() => validateTargetName(invalid)).toThrow(INVALID_TARGET_ERROR)
  }
})

it(
  'imports local CycloneDX with Go stdlib normalization, bundles, and mixed manifests, and refuses other documents',
  async () => {
    const cdxPath = join(directory, 'gateway.cdx.json')
    await writeFile(
      cdxPath,
      JSON.stringify(
        sampleCycloneDx([
          {
            name: 'stdlib',
            purl: 'pkg:golang/stdlib@go1.22.1',
            type: 'library',
            version: 'go1.22.1',
          },
        ]),
      ),
    )

    // 1. Local CycloneDX file: normalizes Go stdlib go-prefix, preserves source='file', matches offline OSV.
    const localResult = await importTarget(
      { database, engine: stubEngine(), scanner: async () => offlineScanner },
      { files: [cdxPath], target: 'local-go' },
    )
    expect(localResult.target.name).toBe('local-go')
    expect(localResult.target.kind).toBe('local')
    expect(localResult.target.images).toHaveLength(1)
    expect(localResult.target.images[0]?.service).toBe('gateway')
    expect(localResult.target.images[0]?.source).toBe('file')
    expect(localResult.match?.summary?.findings).toBe(1)

    const savedDoc = await storedSbom(database, importStorageKey('local-go'), 'gateway')
    expect(JSON.stringify(savedDoc)).toContain('pkg:golang/stdlib@1.22.1')
    expect(JSON.stringify(savedDoc)).not.toContain('@go1.22.1')

    // Visible in Findings, Inventory, and Package Search with NO GitHub connection/selection.
    const feed = parseFindingsFeed(await findingsFeed(database, emptySelection))
    expect(feed.repositories.find((entry) => entry.repository === 'import:local-go')).toMatchObject(
      {
        contract: IMPORTED,
        importKind: 'local',
        images: [{ source: 'file' }],
      },
    )
    expect(
      feed.findings.some(
        (finding) =>
          finding.repository === 'import:local-go' && finding.advisory === 'GO-2024-9999',
      ),
    ).toBe(true)

    const inv = await inventoryOverview({
      database,
      settings: { selection: () => emptySelection },
    })
    expect(inv.repositories.some((entry) => entry.repository === 'import:local-go')).toBe(true)

    const search = await inventorySearch(
      { database, settings: { selection: () => emptySelection } },
      '/api/inventory/search?q=stdlib',
    )
    expect(search.hits.some((hit) => hit.repository === 'import:local-go')).toBe(true)

    // 2. bomscan.sboms/v1 bundle: preserves distinct per-image sources ('oci', 'attestation').
    const bundlePath = join(directory, 'bomscan-sboms.json')
    await writeFile(
      bundlePath,
      JSON.stringify({
        images: [
          {
            digest: `sha256:${'a'.repeat(64)}`,
            reference: 'registry.example/app/api:1.0',
            sbom: sampleCycloneDx([
              {
                name: 'demo-vuln-pkg',
                purl: 'pkg:npm/demo-vuln-pkg@1.0.0',
                type: 'library',
                version: '1.0.0',
              },
            ]),
            service: 'api',
            source: 'oci',
          },
          {
            digest: `sha256:${'b'.repeat(64)}`,
            reference: 'registry.example/app/worker:1.0',
            sbom: sampleCycloneDx([
              {
                name: 'safe-lib',
                purl: 'pkg:npm/safe-lib@3.0.0',
                type: 'library',
                version: '3.0.0',
              },
            ]),
            service: 'worker',
            source: 'attestation',
          },
        ],
        scannedAt: '2026-11-27T00:00:00Z',
        schema: 'bomscan.sboms/v1',
      }),
    )
    const bundleRes = await importTarget(
      { database, engine: stubEngine(), scanner: async () => offlineScanner },
      { files: [bundlePath], target: 'bundle-target' },
    )
    expect(bundleRes.target.images.map((image) => [image.service, image.source])).toStrictEqual([
      ['api', 'oci'],
      ['worker', 'attestation'],
    ])
    expect(bundleRes.match?.summary?.findings).toBe(1)

    // 3. A mixed manifest combining a CycloneDX file and a bundle keeps every image and finding.
    const mixedRes = await importTarget(
      { database, engine: stubEngine(), scanner: async () => offlineScanner },
      {
        items: [{ file: cdxPath, service: 'modern-go' }, { file: bundlePath }],
        target: 'mixed-target',
      },
    )
    expect(mixedRes.target.images.map((image) => [image.service, image.source])).toStrictEqual([
      ['api', 'oci'],
      ['modern-go', 'file'],
      ['worker', 'attestation'],
    ])
    const mixedFindings = await repositoryFindings(database, importStorageKey('mixed-target'))
    expect(mixedFindings.findings.map((finding) => finding.advisory).toSorted()).toStrictEqual([
      'GHSA-xxxx-yyyy-zzzz',
      'GO-2024-9999',
    ])

    // 4. An OSV-Scanner report with its image list, as the retired scan script published it, is
    // no SBOM bomscan reads, and the target it names is not created.
    const scanPath = join(directory, 'scan.json')
    await writeFile(
      scanPath,
      JSON.stringify({
        images: [{ reference: 'registry.example/app/api:1.0', service: 'api' }],
        osv: { results: [] },
        scannedAt: '2026-11-27T00:00:00Z',
      }),
    )
    await expect(
      importTarget(
        { database, engine: stubEngine(), scanner: async () => offlineScanner },
        { files: [scanPath], target: 'scan-target' },
      ),
    ).rejects.toMatchObject({
      message: 'Unsupported import document: expected CycloneDX JSON or bomscan.sboms/v1.',
      status: 400,
    })
    await expect(imageInventory(database, importStorageKey('scan-target'))).resolves.toMatchObject({
      inventory: null,
    })
  },
  SCANNER_TIMEOUT,
)

it('names the image of a single-image bundle after the service it is imported with', async () => {
  const imported = async (target: string, images: unknown[]) =>
    await importTarget(
      { database, engine: stubEngine() },
      {
        document: { images, scannedAt: '2026-11-27T00:00:00Z', schema: 'bomscan.sboms/v1' },
        match: false,
        service: 'gateway',
        target,
      },
    )
  const single = await imported('bundle-single', [bundleImage('api')])
  expect(single.target.images.map((entry) => entry.service)).toStrictEqual(['gateway'])
  await expect(
    storedSbom(database, importStorageKey('bundle-single'), 'gateway'),
  ).resolves.not.toBeNull()
  // With more images the service names none of them, so each keeps its own.
  const pair = await imported('bundle-pair', [bundleImage('api'), bundleImage('worker')])
  expect(pair.target.images.map((entry) => entry.service)).toStrictEqual(['api', 'worker'])
})

it('imports bundles with the metadata of current writers and the labels of earlier browser scans', async () => {
  const generator = { name: 'bomscan-engine', version: '0.9.0' }
  const current = {
    ...bundleImage('api'),
    generator,
    platform: { architecture: 'arm64', os: 'linux', variant: 'v8' },
    source: 'attestation',
    verification: { signature: 'verified', supplied: true, transparencyLog: 'not-checked' },
  }
  const images = [
    current,
    { ...bundleImage('app'), digest: undefined, source: 'Direct browser build' },
    { ...bundleImage('archive'), source: 'bomscan Wasm' },
    bundleImage('unnamed'),
  ]
  const { target } = await importTarget(
    { database, engine: stubEngine() },
    {
      document: { build: null, generator, images, schema: 'bomscan.sboms/v1' },
      match: false,
      target: 'bundle-metadata',
    },
  )
  expect(target.images.map((entry) => [entry.service, entry.source])).toStrictEqual([
    ['api', 'attestation'],
    ['app', 'engine'],
    ['archive', 'engine'],
    ['unnamed', 'file'],
  ])
})

function bundleOf(images: unknown[]) {
  return { images, schema: 'bomscan.sboms/v1' }
}

it('keeps complete, incomplete and unknown coverage apart from import to dashboard', async () => {
  const gap = { classifier: 'postgres', code: 'unsupported-classifier' }
  const later = { code: 'later-code', detail: 'ignored' }

  const target = 'bundle-coverage'
  // The registry path reads the bundle the engine wrote, the local one a file the user supplied.
  const ociSbom: OciSbomRunner = async () => ({
    bundle: bundleOf([
      { ...bundleImage('db'), coverage: { complete: false, gaps: [gap, later] } },
      { ...bundleImage('native'), coverage: { complete: true } },
    ]),
    receipt: {
      items: [],
      output: { file: 'bomscan-sboms.json', sha256: 'a'.repeat(64) },
      platform: { architecture: 'amd64', os: 'linux' },
      raw: '{}',
      schemaVersion: 'bomscan.sbom-receipt/v1',
      verified: false,
    },
  })
  await importTarget(
    { database, engine: stubEngine(), ociSbom },
    {
      items: [
        { document: bundleOf([bundleImage('attested')]) },
        { reference: 'registry.example/db:1' },
      ],
      match: false,
      target,
    },
  )

  const complete = { complete: true, gaps: [] }
  const incomplete = {
    complete: false,
    gaps: [
      { ...gap, ecosystem: null },
      { classifier: null, code: 'later-code', ecosystem: null },
    ],
  }
  const expected = [
    ['attested', null],
    ['db', incomplete],
    ['native', complete],
  ]
  const feed = parseFindingsFeed(structuredClone(await findingsFeed(database, emptySelection)))
  const entry = feed.repositories.find((item) => item.repository === importStorageKey(target))
  expect(entry?.images.map((image) => [image.service, image.coverage])).toStrictEqual(expected)
  const overview = await inventoryOverview({
    database,
    settings: { selection: () => emptySelection },
  })
  const inventory = overview.repositories.find(
    (item) => item.repository === importStorageKey(target),
  )
  expect(inventory?.services.map((item) => [item.service, item.coverage])).toStrictEqual(expected)

  await expect(
    importTarget(
      { database, engine: stubEngine() },
      {
        document: bundleOf([{ ...bundleImage('db'), coverage: { complete: true, gaps: [gap] } }]),
        match: false,
        target,
      },
    ),
  ).rejects.toThrow('Bundle image "db" has invalid coverage')
})

it(
  'isolates same-named imported targets from GitHub repos, survives refresh pruning, and preserves previous inventory on failure',
  async () => {
    const sharedName = 'visorian/shared'
    const cdxV1 = sampleCycloneDx([
      {
        name: 'demo-vuln-pkg',
        purl: 'pkg:npm/demo-vuln-pkg@1.0.0',
        type: 'library',
        version: '1.0.0',
      },
    ])
    const cdxSafe = sampleCycloneDx([
      { name: 'safe-lib', purl: 'pkg:npm/safe-lib@1.0.0', type: 'library', version: '1.0.0' },
    ])

    // Seed a GitHub repository with the EXACT same display name.
    await saveInventory(
      database,
      { branch: 'main', repository: sharedName },
      {
        artifactId: 99,
        build: null,
        contract: SBOMS,
        images: [
          {
            components: [
              {
                name: 'demo-vuln-pkg',
                origin: [],
                package: 'pkg:npm/demo-vuln-pkg@1.0.0',
                purl: 'pkg:npm/demo-vuln-pkg@1.0.0',
                type: 'library',
                version: '1.0.0',
              },
            ],
            coverage: null,
            digest: `sha256:${'1'.repeat(64)}`,
            provenance: null,
            reference: 'ghcr.io/visorian/shared:main',
            sbom: cdxV1,
            service: 'gh-svc',
            source: 'syft',
          },
        ],
        scannedAt: 1_700_000_000_000,
      },
    )
    await matchRepository(database, offlineScanner, sharedName)

    // Import an external target with the SAME name `visorian/shared` (plus another target).
    await importTarget(
      { database, engine: stubEngine(), scanner: async () => offlineScanner },
      { document: cdxV1, service: 'imp-svc', target: sharedName },
    )
    await importTarget(
      { database, engine: stubEngine(), scanner: async () => offlineScanner },
      { document: cdxV1, service: 'other-svc', target: 'surviving-target' },
    )

    // GitHub inventory & findings remain untouched.
    const ghInv = await imageInventory(database, sharedName)
    expect(ghInv.inventory?.contract).toBe(SBOMS)
    expect(ghInv.inventory?.images[0]?.service).toBe('gh-svc')

    // Failed re-import (duplicate service) MUST leave previous imported inventory and findings intact.
    await expect(
      importTarget(
        { database, engine: stubEngine(), scanner: async () => offlineScanner },
        {
          items: [
            { document: cdxSafe, service: 'dup' },
            { document: cdxSafe, service: 'dup' },
          ],
          target: sharedName,
        },
      ),
    ).rejects.toThrow(DUPLICATE_SERVICE_ERROR)
    const afterFailed = await repositoryFindings(database, importStorageKey(sharedName))
    expect(afterFailed.findings).toHaveLength(1)

    // Re-import with match: false clears obsolete findings & matches atomically.
    const noMatch = await importTarget(
      { database, engine: stubEngine(), scanner: async () => offlineScanner },
      { document: cdxSafe, match: false, service: 'imp-svc-v2', target: sharedName },
    )
    expect(noMatch.match).toBeNull()
    expect(noMatch.target.findings).toBe(0)
    expect(noMatch.target.matchedAt).toBeNull()
    const clearedFindings = await repositoryFindings(database, importStorageKey(sharedName))
    expect(clearedFindings.findings).toHaveLength(0)

    // Refresh with GitHub disconnected re-matches imported targets without contacting GitHub.
    const refreshReport = await refresh(
      {
        database,
        scanner: async () => offlineScanner,
        settings: {
          configured: () => false,
          publicToken: () => {
            throw new Error('Must not call GitHub')
          },
          connection: () => {
            throw new Error('Must not call GitHub')
          },
          selection: () => emptySelection,
        },
      },
      'api',
    )
    expect(
      refreshReport.matched.some((entry) => entry.repository === importStorageKey(sharedName)),
    ).toBe(true)
    expect(
      refreshReport.matched.some(
        (entry) =>
          entry.repository === importStorageKey('surviving-target') &&
          entry.summary?.findings === 1,
      ),
    ).toBe(true)

    // Pruning GitHub repositories MUST preserve imported targets.
    const pruned = await pruneRepositories(database, (repo) => repo === sharedName)
    expect(pruned).toStrictEqual([])
    const listed = await listImportedTargets(database)
    expect(listed.targets.map((entry) => entry.name)).toStrictEqual([
      'surviving-target',
      sharedName,
    ])

    // Deleting imported target `visorian/shared` MUST leave GitHub `visorian/shared` completely intact!
    await deleteImportedTarget(database, sharedName)
    const ghAfterDelete = await imageInventory(database, sharedName)
    expect(ghAfterDelete.inventory?.contract).toBe(SBOMS)
    const ghFindingsAfterDelete = await repositoryFindings(database, sharedName)
    expect(ghFindingsAfterDelete.findings).toHaveLength(1)
    const impAfterDelete = await imageInventory(database, importStorageKey(sharedName))
    expect(impAfterDelete.inventory).toBeNull()
  },
  SCANNER_TIMEOUT,
)

it('keeps remote OCI imports on the native engine when computed builds run in an unkernel guest', async () => {
  const native = join(directory, 'bomscan-engine')
  const runner = join(directory, 'engine-vm')
  // Each records its first argument, then fails the import.
  await Promise.all(
    [native, runner].map(async (path) => {
      await writeFile(path, `#!/bin/sh\nprintf '%s\\n' "$1" >> "$0.calls"\nexit 1\n`, {
        mode: 0o755,
      })
    }),
  )
  const engine = { ...stubEngine(), executable: native, runner, runtime: 'unkernel' as const }
  await expect(
    importTarget(
      { database, engine },
      { match: false, references: ['api=registry.example/app/api:v1'], target: 'oci-native' },
    ),
  ).rejects.toThrow('Inventory engine exited')
  await expect(readFile(`${native}.calls`, 'utf8')).resolves.toBe('sbom\n')
  await expect(readFile(`${runner}.calls`, 'utf8')).rejects.toThrow('ENOENT')
}, 60_000)

it('keeps remote OCI imports on the native engine when auto picked the unkernel guest', async () => {
  const native = join(directory, 'bomscan-engine')
  const runner = join(directory, 'engine-vm')
  const answer = JSON.stringify({
    distro: { image: 'debian-13.7-d52108f96c62d403', sha256: 'd'.repeat(64) },
    engine: { sha256: 'e'.repeat(64), version: '0.1.0' },
    kernel: { sha256: 'k'.repeat(64) },
    platform: 'linux/arm64',
    runtime: 'unkernel',
    sdk: { version: '0.2.0-261128-df6d726' },
    syft: { sha256: 'f'.repeat(64), version: '1.55.0' },
  })
  // Each records its first argument; the runner answers `runtime`, and everything else fails.
  await writeFile(native, `#!/bin/sh\nprintf '%s\\n' "$1" >> "$0.calls"\nexit 1\n`, {
    mode: 0o755,
  })
  await writeFile(
    runner,
    `#!/bin/sh\nprintf '%s\\n' "$1" >> "$0.calls"\n[ "$1" = runtime ] && printf '%s\\n' '${answer}' && exit 0\nexit 1\n`,
    { mode: 0o755 },
  )
  // The runner needs Node, Git and flock on PATH; this one has only those, each doing nothing.
  const bin = join(directory, 'bin')
  await mkdir(bin)
  await Promise.all(
    ['node', 'git', 'flock'].map(async (name) => {
      await writeFile(join(bin, name), '#!/bin/sh\n', { mode: 0o755 })
    }),
  )
  vi.stubEnv('PATH', bin)
  // The stub's Syft doesn't exist, so the native check fails and auto falls back.
  const engine = { ...stubEngine(), executable: native, runner, runtime: 'auto' as const }
  await expect(runtimeChoice(engine)).resolves.toMatchObject({
    picked: 'auto',
    runtime: 'unkernel',
  })
  await expect(
    importTarget(
      { database, engine },
      { match: false, references: ['api=registry.example/app/api:v1'], target: 'oci-auto' },
    ),
  ).rejects.toThrow('Inventory engine exited')
  const nativeCalls = (await readFile(`${native}.calls`, 'utf8')).trim().split('\n')
  expect(nativeCalls.at(-1)).toBe('sbom')
  await expect(readFile(`${runner}.calls`, 'utf8')).resolves.toBe('runtime\n')
}, 60_000)

it('forwards OCI options and writes inline PEM public keys with mode 0600 cleaned up in finally', async () => {
  const seenKeyPaths: string[] = []
  let seenMode = 0
  let seenKeyContent = ''
  const stubOci: OciSbomRunner = async (request) => {
    expect(request.platform).toBe('linux/arm64')
    expect(request.sbomRepo).toBe('registry.example/sboms')
    expect(request.scanMissing).toBe(true)
    expect(request.publicKeys).toHaveLength(1)
    const [keyPath] = request.publicKeys ?? []
    expect(keyPath).toBeDefined()
    if (keyPath !== undefined) {
      seenKeyPaths.push(keyPath)
      const info = await stat(keyPath)
      seenMode = info.mode & 0o777
      seenKeyContent = await readFile(keyPath, 'utf8')
    }
    return {
      bundle: {
        images: [
          {
            digest: `sha256:${'c'.repeat(64)}`,
            reference: 'registry.example/app/api:v1',
            sbom: sampleCycloneDx([
              {
                name: 'stdlib',
                purl: 'pkg:golang/stdlib@go1.22.0',
                type: 'library',
                version: 'go1.22.0',
              },
            ]),
            service: 'api',
            source: 'attestation',
          },
        ],
        scannedAt: '2026-11-27T00:00:00Z',
        schema: 'bomscan.sboms/v1',
      },
      receipt: {
        items: [
          {
            cached: false,
            digest: `sha256:${'c'.repeat(64)}`,
            kind: 'image',
            reference: 'registry.example/app/api:v1',
            service: 'api',
            source: 'attestation',
          },
        ],
        output: { file: 'bomscan-sboms.json', sha256: 'a'.repeat(64) },
        platform: { architecture: 'arm64', os: 'linux' },
        raw: '{}',
        schemaVersion: 'bomscan.sbom-receipt/v1',
        verified: true,
      },
    }
  }

  const result = await importTarget(
    { database, engine: stubEngine(), ociSbom: stubOci },
    {
      match: false,
      platform: 'linux/arm64',
      publicKeys: ['-----BEGIN PUBLIC KEY-----\nTESTKEY\n-----END PUBLIC KEY-----\n'],
      references: ['api=registry.example/app/api:v1'],
      sbomRepo: 'registry.example/sboms',
      scanMissing: true,
      target: 'oci-verified',
    },
  )
  expect(result.target.kind).toBe('oci')
  expect(result.target.images[0]?.source).toBe('attestation')
  expect(result.target.metadata).toMatchObject({
    requestedImage: 'registry.example/app/api:v1',
    platform: 'linux/arm64',
    verified: true,
  })
  expect(result.ociReceipt?.verified).toBe(true)
  expect(seenMode).toBe(0o600)
  expect(seenKeyContent).toContain('BEGIN PUBLIC KEY')
  // Temp key file MUST have been removed in finally.
  await Promise.all(
    seenKeyPaths.map(async (keyPath) => {
      await expect(stat(keyPath)).rejects.toThrow(ENOENT_ERROR)
    }),
  )
})

it(
  'serves GET/POST/DELETE /api/imports with validation, local same-origin checks, and full cleanup',
  async () => {
    const dataDir = join(directory, '.data')
    const settings = await createSettingsService(database, dataDir)
    const services: Services = {
      connector: new GitHubConnector(() => settings.connection()),
      database,
      engine: stubEngine(),
      refresher: new Refresher({
        database,
        scanner: async () => offlineScanner,
        settings,
      }),
      scanner: async () => offlineScanner,
      settings,
    }
    const handle = application({ root: directory, services, vite: null })
    const server = createServer((req, res) => {
      void handle(req, res)
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (address === null || typeof address === 'string') {
      throw new TypeError('No server TCP address')
    }
    const base = `http://127.0.0.1:${address.port}`
    try {
      // Cross-origin POST is rejected.
      const forbidden = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({ document: sampleCycloneDx([]), target: 't1' }),
        headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' },
        method: 'POST',
      })
      expect(forbidden.status).toBe(403)

      // Invalid target name returns 400.
      const invalid = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({ document: sampleCycloneDx([]), target: '../bad' }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      expect(invalid.status).toBe(400)

      // Malformed CycloneDX component (missing required name/type) returns 400, not 500.
      const malformedComponent = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({
          document: sampleCycloneDx([{ version: '1.0.0' }]),
          target: 'bad-component',
        }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      expect(malformedComponent.status).toBe(400)

      // Present non-array `components` (top-level or nested) returns 400 and never replaces an existing target.
      const nonArrayComponents = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({
          document: { bomFormat: 'CycloneDX', components: {}, specVersion: '1.6' },
          target: 'bad-components-obj',
        }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      expect(nonArrayComponents.status).toBe(400)
      const nestedNonArray = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({
          document: sampleCycloneDx([{ components: {}, name: 'parent', type: 'library' }]),
          target: 'bad-nested-components',
        }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      expect(nestedNonArray.status).toBe(400)

      // Omitted `components` is still accepted as an empty inventory.
      const omittedComponents = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({
          document: { bomFormat: 'CycloneDX', specVersion: '1.6' },
          match: false,
          target: 'empty-omitted',
        }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      expect(omittedComponents.status).toBe(200)
      await deleteImportedTarget(database, 'empty-omitted')

      // Valid inline CycloneDX POST succeeds and matches offline OSV.
      const created = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({
          document: sampleCycloneDx([
            {
              name: 'demo-vuln-pkg',
              purl: 'pkg:npm/demo-vuln-pkg@1.0.0',
              type: 'library',
              version: '1.0.0',
            },
          ]),
          service: 'web',
          target: 'api-demo',
        }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'POST',
      })
      expect(created.status).toBe(200)
      const createdBody = fields(await created.json())
      expect(fields(createdBody.get('target')).get('findings')).toBe(1)

      // GET /api/imports lists the target.
      const listRes = await fetch(`${base}/api/imports`)
      expect(listRes.status).toBe(200)
      const targets = array(fields(await listRes.json()).get('targets'))
      expect(targets).toHaveLength(1)
      expect(string(fields(targets[0]).get('name'))).toBe('api-demo')

      // DELETE missing target returns 404.
      const missing = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({ name: 'does-not-exist' }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'DELETE',
      })
      expect(missing.status).toBe(404)

      // DELETE existing target removes all associated rows.
      const deleted = await fetch(`${base}/api/imports`, {
        body: JSON.stringify({ name: 'api-demo' }),
        headers: { 'Content-Type': 'application/json', Origin: base },
        method: 'DELETE',
      })
      expect(deleted.status).toBe(200)
      const afterList = array(
        fields(await (await fetch(`${base}/api/imports`)).json()).get('targets'),
      )
      expect(afterList).toHaveLength(0)
      const counts = await Promise.all(
        [
          'image_inventories',
          'image_sboms',
          'image_components',
          'findings',
          'finding_locations',
          'matches',
        ].map(async (table) => {
          const countRow: unknown = await database.get(
            `SELECT count(*) AS n FROM ${table} WHERE repository = ?`,
            importStorageKey('api-demo'),
          )
          return fields(countRow).get('n')
        }),
      )
      expect(counts).toStrictEqual([0, 0, 0, 0, 0, 0])
    } finally {
      await closeServer(server)
    }
  },
  SCANNER_TIMEOUT,
)

async function waitForFile(path: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  const poll = async (): Promise<void> => {
    try {
      await stat(path)
    } catch {
      if (Date.now() > deadline) {
        throw new Error(`Timed out waiting for ${path}`)
      }
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 25)
      })
      await poll()
    }
  }
  await poll()
}

async function makeGatedScanner(
  label: string,
  mode: 'real' | 'fail',
): Promise<{
  readonly scanner: OsvScanner
  readonly started: string
  readonly release: string
}> {
  const started = join(directory, `${label}.started`)
  const release = join(directory, `${label}.release`)
  const wrapper = join(directory, `${label}-osv.sh`)
  const body =
    mode === 'real'
      ? `#!/bin/sh
touch "${started}"
while [ ! -f "${release}" ]; do sleep 0.02; done
exec "${offlineScanner.path}" "$@"
`
      : `#!/bin/sh
touch "${started}"
while [ ! -f "${release}" ]; do sleep 0.02; done
echo "simulated delayed scanner failure" >&2
exit 2
`
  await writeFile(wrapper, body, { mode: 0o755 })
  return {
    release,
    scanner: { ...offlineScanner, path: wrapper },
    started,
  }
}

it(
  'prevents a stale in-flight scan from restoring findings or error rows after re-import or deletion',
  async ({ onTestFinished }) => {
    // Stop any scanner still waiting for its release file before the database and directory go away.
    const startMatch = async (scanner: OsvScanner, target: string) => {
      const stop = new AbortController()
      const match = matchRepository(
        database,
        scanner,
        importStorageKey(target),
        undefined,
        stop.signal,
      )
      onTestFinished(async () => {
        stop.abort()
        await match
      }, SCANNER_TIMEOUT)
      await match
    }
    const cdxVuln = sampleCycloneDx([
      {
        name: 'demo-vuln-pkg',
        purl: 'pkg:npm/demo-vuln-pkg@1.0.0',
        type: 'library',
        version: '1.0.0',
      },
    ])
    const cdxSafe = sampleCycloneDx([
      { name: 'safe-lib', purl: 'pkg:npm/safe-lib@2.0.0', type: 'library', version: '2.0.0' },
    ])

    // 1. Re-import with match: false while a scan of generation 1 is in-flight.
    await importTarget(
      { database, engine: stubEngine() },
      { document: cdxVuln, match: false, service: 'svc', target: 'race-reimport' },
    )
    const gate1 = await makeGatedScanner('reimport-ok', 'real')
    const staleMatch = startMatch(gate1.scanner, 'race-reimport')
    await waitForFile(gate1.started)
    await importTarget(
      { database, engine: stubEngine() },
      { document: cdxSafe, match: false, service: 'svc', target: 'race-reimport' },
    )
    await writeFile(gate1.release, 'go\n')
    await staleMatch

    const afterReimport = await repositoryFindings(database, importStorageKey('race-reimport'))
    expect(afterReimport.findings).toHaveLength(0)
    expect(afterReimport.match.matchedAt).toBeNull()
    expect(afterReimport.match.error).toBeNull()

    // 2. Delete target while both a succeeding scan and a failing scan are in-flight.
    await importTarget(
      { database, engine: stubEngine() },
      { document: cdxVuln, match: false, service: 'svc', target: 'race-delete' },
    )
    const gateOk = await makeGatedScanner('delete-ok', 'real')
    const gateFail = await makeGatedScanner('delete-fail', 'fail')
    const staleOk = startMatch(gateOk.scanner, 'race-delete')
    const staleFail = startMatch(gateFail.scanner, 'race-delete')
    await Promise.all([waitForFile(gateOk.started), waitForFile(gateFail.started)])

    await deleteImportedTarget(database, 'race-delete')
    await Promise.all([writeFile(gateOk.release, 'go\n'), writeFile(gateFail.release, 'go\n')])
    await Promise.all([staleOk, staleFail])

    const remainingCounts = await Promise.all(
      ['findings', 'finding_locations', 'matches'].map(async (table) => {
        const row: unknown = await database.get(
          `SELECT count(*) AS n FROM ${table} WHERE repository = ?`,
          importStorageKey('race-delete'),
        )
        return fields(row).get('n')
      }),
    )
    expect(remainingCounts).toStrictEqual([0, 0, 0])
  },
  SCANNER_TIMEOUT,
)

it.skipIf(process.env['BOMSCAN_E2E'] !== '1')(
  'real-engine OCI artifact import resolves authenticated CycloneDX via bomscan-engine sbom with Syft absent',
  async () => {
    const cdxBytes = Buffer.from(
      JSON.stringify(
        sampleCycloneDx([
          {
            name: 'stdlib',
            purl: 'pkg:golang/stdlib@go1.22.1',
            type: 'library',
            version: 'go1.22.1',
          },
        ]),
      ),
    )
    const configBytes = Buffer.from('{}')
    const layerDigest = `sha256:${createHash('sha256').update(cdxBytes).digest('hex')}`
    const configDigest = `sha256:${createHash('sha256').update(configBytes).digest('hex')}`
    const manifestBytes = Buffer.from(
      JSON.stringify({
        config: {
          digest: configDigest,
          mediaType: 'application/vnd.cyclonedx+json',
          size: configBytes.length,
        },
        layers: [
          {
            digest: layerDigest,
            mediaType: 'application/vnd.cyclonedx+json',
            size: cdxBytes.length,
          },
        ],
        mediaType: 'application/vnd.oci.image.manifest.v1+json',
        schemaVersion: 2,
      }),
    )
    const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`
    const expectedAuth = `Basic ${Buffer.from('e2e-user:e2e-pass').toString('base64')}`

    const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (req.headers.authorization !== expectedAuth) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="bomscan-e2e"' }).end('unauthorized')
        return
      }
      const url = req.url ?? '/'
      if (url === '/v2/' || url === '/v2') {
        res.writeHead(200, { 'Docker-Distribution-Api-Version': 'registry/2.0' }).end('{}')
        return
      }
      if (
        url === `/v2/demo/sbom/manifests/v1` ||
        url === `/v2/demo/sbom/manifests/${manifestDigest}`
      ) {
        res.writeHead(200, {
          'Content-Length': String(manifestBytes.length),
          'Content-Type': 'application/vnd.oci.image.manifest.v1+json',
          'Docker-Content-Digest': manifestDigest,
        })
        res.end(req.method === 'HEAD' ? undefined : manifestBytes)
        return
      }
      if (url === `/v2/demo/sbom/blobs/${layerDigest}`) {
        res.writeHead(200, {
          'Content-Length': String(cdxBytes.length),
          'Content-Type': 'application/vnd.cyclonedx+json',
          'Docker-Content-Digest': layerDigest,
        })
        res.end(req.method === 'HEAD' ? undefined : cdxBytes)
        return
      }
      if (url === `/v2/demo/sbom/blobs/${configDigest}`) {
        res.writeHead(200, {
          'Content-Length': String(configBytes.length),
          'Content-Type': 'application/vnd.cyclonedx+json',
          'Docker-Content-Digest': configDigest,
        })
        res.end(req.method === 'HEAD' ? undefined : configBytes)
        return
      }
      res.writeHead(404).end('not found')
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (address === null || typeof address === 'string') {
      throw new TypeError('No registry TCP address')
    }
    const host = `127.0.0.1:${address.port}`
    const dockerCfgDir = join(directory, 'docker-config')
    await mkdir(dockerCfgDir, { recursive: true })
    await writeFile(
      join(dockerCfgDir, 'config.json'),
      JSON.stringify({
        auths: {
          [host]: { auth: Buffer.from('e2e-user:e2e-pass').toString('base64') },
        },
      }),
      { mode: 0o600 },
    )
    const prevDockerConfig = process.env['DOCKER_CONFIG']
    process.env['DOCKER_CONFIG'] = dockerCfgDir
    try {
      const engine = {
        ...engineFromEnvironment(root, join(directory, '.data')),
        syft: '/nonexistent/syft',
      }
      const result = await importTarget(
        { database, engine, scanner: async () => offlineScanner },
        {
          sbomReferences: [`api=${host}/demo/sbom:v1`],
          target: 'e2e-oci-target',
        },
      )
      expect(result.target.kind).toBe('oci')
      expect(result.target.images).toHaveLength(1)
      expect(result.target.images[0]?.service).toBe('api')
      expect(result.target.images[0]?.source).toBe('oci')
      expect(result.match?.summary?.findings).toBe(1)
      const stored = await repositoryFindings(database, importStorageKey('e2e-oci-target'))
      expect(stored.findings[0]?.advisory).toBe('GO-2024-9999')
    } finally {
      if (prevDockerConfig === undefined) {
        Reflect.deleteProperty(process.env, 'DOCKER_CONFIG')
      } else {
        process.env['DOCKER_CONFIG'] = prevDockerConfig
      }
      await closeServer(server)
    }
  },
  E2E_TIMEOUT,
)
