import { createKernel, fetchRoutes } from 'unkernel/web'

import { fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { registryPin, resolvePackage } from './javascript-npm.ts'
import type { PackagePin } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { archives, setup } from './project-script.ts'
import { guestRegistry } from './runner-registry.ts'
import {
  extractTarPackageJsons,
  extractUncompressedTarEntries,
  packGzipTar,
  packTar,
} from './tar-manifests.ts'
import { rewriteYarnLockForGuest } from './yarn-lock.ts'

export interface YarnRunnerPlan {
  readonly base: string
  readonly workdir: string
  readonly apk: string[]
  readonly upgrade: boolean
  readonly removeNpm: boolean
  readonly copyPackageJson: boolean
}

export interface InstalledYarnPackage {
  readonly dir: string
  readonly name: string
  readonly version: string
}

const NPM_REGISTRY = 'https://registry.npmjs.org'
const WORKDIR = /^\/(?:[\w+-][\w.+-]*(?:\/[\w+-][\w.+-]*)*)?$/u
const UNSAFE_PATH = /[\p{Cc}\\]/u
const METADATA_LIMIT = 64 * 1024 ** 2
const DOWNLOAD_LIMIT = 192 * 1024 ** 2
const MAX_MANIFESTS = 10_000
const decoder = new TextDecoder()
const encoder = new TextEncoder()
const pathCollator = new Intl.Collator('en')

const RESOLUTION_FIELDS = [
  'name',
  'version',
  'dependencies',
  'optionalDependencies',
  'peerDependencies',
  'peerDependenciesMeta',
  'os',
  'cpu',
  'engines',
  'bundledDependencies',
  'bundleDependencies',
  'workspaces',
] as const

export function sanitizeYarnManifest(
  raw: unknown,
  expectedName: string,
  expectedVersion: string,
  expectedSha512?: string,
): { json: string; verifiedIntegrity: boolean } {
  const data = fields(raw)
  const name = string(data.get('name'))
  const version = string(data.get('version'))
  if (name !== expectedName || version !== expectedVersion) {
    throw new Error(`Registry manifest mismatch for ${expectedName}@${expectedVersion}.`)
  }
  let verifiedIntegrity = false
  if (expectedSha512 !== undefined) {
    const dist = optional(data.get('dist'), fields)
    const integrity = dist?.get('integrity')
    if (typeof integrity === 'string') {
      if (integrity !== `sha512-${expectedSha512}`) {
        throw new Error(`Registry integrity mismatch for ${expectedName}@${expectedVersion}.`)
      }
      verifiedIntegrity = true
    }
  }
  const kept = new Map<string, unknown>()
  for (const key of RESOLUTION_FIELDS) {
    if (data.has(key)) {
      kept.set(key, data.get(key))
    }
  }
  return { json: JSON.stringify(Object.fromEntries(kept)), verifiedIntegrity }
}

async function fetchRegistryMetadata(
  name: string,
  version: string,
  signal?: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  const url = `${NPM_REGISTRY}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`
  const response = await fetch(url, {
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    signal: signal ?? null,
  })
  if (!response.ok) {
    throw new Error(
      `The npm registry returned HTTP ${String(response.status)} for ${name}@${version}.`,
    )
  }
  return new Uint8Array(await response.arrayBuffer())
}

/**
 * Serve minimal manifest-only `.tgz` archives during Phase 1 so Yarn v1 runs
 * exact resolution, peer-dependency retention, compatibility checks and
 * hoisting without downloading non-Linux or dev-only native binary payloads.
 */
export function yarnManifestHandler(
  pins: ReadonlyMap<string, PackagePin>,
  names: ReadonlyMap<string, string>,
  log: BuildLog,
  fetchMetadata = fetchRegistryMetadata,
  fetchArchive = download,
): (request: Request) => Promise<Response> {
  const cache = new Map<string, Promise<Uint8Array<ArrayBuffer>>>()
  let metadataBytes = 0
  let count = 0

  async function buildManifestArchive(
    name: string,
    pin: PackagePin,
    signal?: AbortSignal,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const rawBytes = await fetchMetadata(name, pin.version, signal)
    metadataBytes += rawBytes.length
    if (metadataBytes > METADATA_LIMIT) {
      throw new Error('Yarn runner metadata exceeds 64 MiB.')
    }
    const { json, verifiedIntegrity } = sanitizeYarnManifest(
      parse(decoder.decode(rawBytes)),
      name,
      pin.version,
      pin.sha512,
    )
    if (!verifiedIntegrity) {
      // Older registry records can omit dist.integrity; verify the real tarball directly.
      const tgz = await fetchArchive(pin, undefined, signal)
      const extracted = await extractTarPackageJsons(tgz)
      const rootPkg = extracted.get('package.json')
      if (!rootPkg) {
        throw new Error(`Missing package.json inside ${name}@${pin.version}.`)
      }
      const checked = sanitizeYarnManifest(parse(decoder.decode(rootPkg)), name, pin.version)
      return await packGzipTar([
        { path: 'package/package.json', bytes: encoder.encode(checked.json) },
      ])
    }
    count++
    if (count % 100 === 0) {
      log(`Resolved ${String(count)} locked Yarn package manifests`)
    }
    return await packGzipTar([{ path: 'package/package.json', bytes: encoder.encode(json) }])
  }

  async function loadCached(
    pathname: string,
    name: string,
    pin: PackagePin,
    signal?: AbortSignal,
  ): Promise<Uint8Array<ArrayBuffer>> {
    try {
      return await buildManifestArchive(name, pin, signal)
    } catch (error) {
      cache.delete(pathname)
      throw error
    }
  }

  return async (request: Request) => {
    const url = new URL(request.url)
    if (request.method !== 'GET' || url.origin !== guestRegistry || url.search || url.hash) {
      return new Response(null, { status: 403 })
    }
    const pin = pins.get(url.pathname)
    const name = names.get(url.pathname)
    if (!pin || name === undefined) {
      return new Response(null, { status: 404 })
    }
    let pending = cache.get(url.pathname)
    if (!pending) {
      pending = loadCached(url.pathname, name, pin, request.signal)
      cache.set(url.pathname, pending)
    }
    const bytes = await pending
    return new Response(bytes)
  }
}

export function yarnPreloadScript(nodeVersion: string): string {
  const version = JSON.stringify(`v${nodeVersion}`)
  const bare = JSON.stringify(nodeVersion)
  return `Object.defineProperty(process, 'arch', { value: 'x64', configurable: true })
Object.defineProperty(process, 'version', { value: ${version}, configurable: true })
Object.defineProperty(process.versions, 'node', { value: ${bare}, configurable: true })
`
}

/**
 * Download and cryptographically verify ONLY the real npm tarballs that Yarn
 * actually linked into production `node_modules`, streaming each archive to
 * capture both root and nested `package.json` manifests (e.g. bundled packages)
 * while discarding non-manifest payloads.
 */
export async function hydrateInstalledYarnManifests(
  installed: readonly InstalledYarnPackage[],
  byPackage: ReadonlyMap<string, PackagePin>,
  rootManifest: { path: string; bytes: Uint8Array } | undefined,
  log: BuildLog,
  fetchArchive = download,
): Promise<Uint8Array<ArrayBuffer>> {
  const groups = new Map<
    string,
    { name: string; version: string; pin: PackagePin; dirs: string[] }
  >()
  const directPaths = new Set<string>()
  for (const item of installed) {
    const pkgKey = `${item.name}\0${item.version}`
    const pin = byPackage.get(pkgKey)
    if (!pin) {
      throw new Error(`Installed Yarn package ${item.name}@${item.version} is not in yarn.lock.`)
    }
    directPaths.add(`${item.dir}/package.json`)
    const existing = groups.get(pkgKey)
    if (existing) {
      existing.dirs.push(item.dir)
    } else {
      groups.set(pkgKey, { name: item.name, version: item.version, pin, dirs: [item.dir] })
    }
  }

  log(`Verifying ${String(groups.size)} installed production Yarn packages`, 48)
  const outputs = new Map<string, Uint8Array>()
  let totalBytes = 0
  let verified = 0
  const queue = groups.values()

  async function worker(): Promise<void> {
    for (const pkg of queue) {
      // oxlint-disable-next-line no-await-in-loop -- bound concurrent tarball downloads and memory.
      const tgz = await fetchArchive(pkg.pin)
      totalBytes += tgz.length
      if (totalBytes > DOWNLOAD_LIMIT) {
        throw new Error('Yarn runner downloads exceed 192 MiB.')
      }
      // oxlint-disable-next-line no-await-in-loop -- stream and extract manifests sequentially per worker.
      const manifests = await extractTarPackageJsons(tgz)
      const rootPkg = manifests.get('package.json')
      if (!rootPkg) {
        throw new Error(`Missing package.json inside ${pkg.name}@${pkg.version}.`)
      }
      const parsed = fields(parse(decoder.decode(rootPkg)))
      if (
        string(parsed.get('name')) !== pkg.name ||
        string(parsed.get('version')) !== pkg.version
      ) {
        throw new Error(`Tarball manifest mismatch for ${pkg.name}@${pkg.version}.`)
      }
      for (const dir of pkg.dirs) {
        for (const [subPath, bytes] of manifests) {
          const fullPath = `${dir}/${subPath}`
          if (subPath !== 'package.json' && directPaths.has(fullPath)) {
            continue
          }
          if (outputs.size >= MAX_MANIFESTS) {
            throw new Error('Yarn runner manifest count exceeds limit.')
          }
          outputs.set(fullPath, bytes)
        }
      }
      verified++
      if (verified % 50 === 0 || verified === groups.size) {
        log(
          `Verified ${String(verified)} / ${String(groups.size)} production Yarn packages`,
          48 + (16 * verified) / groups.size,
        )
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(groups.size, 6) }, worker))
  if (rootManifest) {
    outputs.set(rootManifest.path, rootManifest.bytes)
  }
  const entries = [...outputs.entries()]
    .toSorted(([a], [b]) => pathCollator.compare(a, b))
    .map(([path, bytes]) => ({ path, bytes }))
  if (entries.length === 0) {
    throw new Error('Yarn runner produced no package manifests.')
  }
  log(`Scanning ${String(entries.length)} verified Yarn runner manifests`, 67)
  return packTar(entries)
}

export async function runnerYarn(
  plan: YarnRunnerPlan,
  files: ReadonlyMap<string, Uint8Array>,
  nodeVersion: string,
  yarnVersion: string,
  log: BuildLog,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!WORKDIR.test(plan.workdir)) {
    throw new Error('Unsupported Yarn runner working directory.')
  }
  const manifest = files.get('package.json')
  const lockBytes = files.get('yarn.lock')
  if (!manifest || !lockBytes) {
    throw new Error('Missing package.json or yarn.lock for the Yarn production runner.')
  }
  const { lockfile, pins, names, byPackage } = rewriteYarnLockForGuest(
    decoder.decode(lockBytes),
    guestRegistry,
    registryPin,
    true,
  )
  log(`Resolving locked production Yarn dependencies with yarn ${yarnVersion} for Linux x64`, 36)
  const yarnPin = await resolvePackage(new Map(), 'yarn', yarnVersion)
  if (yarnPin.version !== yarnVersion) {
    throw new Error('Unexpected Yarn release.')
  }
  const [inputs, yarnArchive] = await Promise.all([archives(new Map(), log), download(yarnPin)])
  inputs.writeFile('yarn', yarnArchive)
  inputs.writeFile('package.json', manifest.slice())
  inputs.writeFile('yarn.lock', lockfile)
  inputs.writeFile('target.mjs', yarnPreloadScript(nodeVersion))

  let phase1Tar: Uint8Array<ArrayBuffer>
  const dir = plan.workdir === '/' ? '' : plan.workdir
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    net: fetchRoutes(undefined, { 'npm.invalid': yarnManifestHandler(pins, names, log) }),
    memoryMiB: 2048,
    mounts: { '/archives': { fs: inputs, readOnly: true } },
  })
  try {
    const cwd = `/tmp/root${dir}`
    const prep = await vm.exec('sh', [
      '-ec',
      `${setup}
mkdir -p /tmp/yarn "$1"
tar -xzf /archives/yarn -C /tmp/yarn --strip-components=1
cp /archives/package.json "$1/package.json"
cp /archives/yarn.lock "$1/yarn.lock"`,
      'yarn-runner',
      cwd,
    ])
    if (prep.exitCode !== 0) {
      throw new Error(prep.stderr || 'Could not prepare the offline Yarn runner.')
    }
    const result = await vm.exec(
      '/bin/bun',
      [
        '--preload=/archives/target.mjs',
        '/tmp/yarn/bin/yarn.js',
        'install',
        '--production',
        '--frozen-lockfile',
        '--ignore-scripts',
        '--non-interactive',
        '--no-progress',
        '--network-concurrency',
        '12',
        '--cache-folder',
        '/tmp/yarn-cache',
        '--registry',
        guestRegistry,
      ],
      {
        cwd,
        env: {
          HOME: '/tmp',
          PATH: '/bin:/usr/bin',
          CI: 'true',
          NO_COLOR: '1',
          NODE_ENV: 'production',
          BUN_JSC_useJIT: 'false',
          BUN_INSTALL_AUTO: 'disable',
          BUN_DISABLE_CRASH_REPORTING: '1',
        },
        maxBuffer: 4 * 1024 ** 2,
      },
    )
    if (result.exitCode !== 0) {
      throw new Error(`Yarn runner install failed. ${(result.stdout + result.stderr).slice(-800)}`)
    }
    const nmRoot = dir ? `.${dir}/node_modules` : './node_modules'
    const found = await vm.exec(
      'sh',
      [
        '-ec',
        'if [ -d "$1" ]; then find "$1" -type f -name package.json -print0; fi',
        'find',
        nmRoot,
      ],
      { cwd: '/tmp/root', maxBuffer: 2 * 1024 ** 2 },
    )
    const paths = found.stdout
      .split('\0')
      .filter((path) => path !== '')
      .toSorted()
    if (
      found.exitCode !== 0 ||
      paths.length > MAX_MANIFESTS ||
      paths.some((path) => UNSAFE_PATH.test(path))
    ) {
      throw new Error('Invalid Yarn runner manifest list.')
    }
    if (paths.length === 0) {
      phase1Tar = packTar([])
    } else {
      const tar = await vm.exec('tar', ['-cf', '-', '-T', '-'], {
        cwd: '/tmp/root',
        input: `${paths.join('\n')}\n`,
        encoding: 'buffer',
        maxBuffer: 32 * 1024 ** 2,
      })
      if (
        tar.exitCode !== 0 ||
        tar.stdout.length === 0 ||
        !(tar.stdout.buffer instanceof ArrayBuffer)
      ) {
        throw new Error('Could not read resolved Yarn runner manifests.')
      }
      phase1Tar = new Uint8Array(tar.stdout.buffer, tar.stdout.byteOffset, tar.stdout.byteLength)
    }
  } finally {
    await vm.stop()
  }

  const installed: InstalledYarnPackage[] = []
  for (const [entryPath, bytes] of extractUncompressedTarEntries(phase1Tar)) {
    if (!entryPath.endsWith('/package.json')) {
      continue
    }
    const parsed = fields(parse(decoder.decode(bytes)))
    installed.push({
      dir: entryPath.slice(0, -'/package.json'.length),
      name: string(parsed.get('name')),
      version: string(parsed.get('version')),
    })
  }
  const rootPath = dir ? `${dir.slice(1)}/package.json` : 'package.json'
  return await hydrateInstalledYarnManifests(
    installed,
    byPackage,
    plan.copyPackageJson ? { path: rootPath, bytes: manifest } : undefined,
    log,
  )
}
