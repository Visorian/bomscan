/*
 * Where the runner finds the SDK, the guest's engine and Syft, and its state, and what it pins.
 * Every input the guest runs is checked against a SHA-256 before use.
 */
import { createHash, randomUUID } from 'node:crypto'
import type { BigIntStats } from 'node:fs'
import { lstatSync } from 'node:fs'
import { mkdir, open, readFile, rename, rm, stat, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { checkSupport } from 'unkernel/node'

const root = fileURLToPath(new URL('../..', import.meta.url))
const packageRoot = fileURLToPath(new URL('..', import.meta.url))

interface Pins {
  readonly unkernel: string
  readonly kernelSha256: string
  readonly distro: { readonly name: string; readonly image: string; readonly sha256: string }
}

interface Settings {
  /** The setup image, its lock and the per-invocation run directories. */
  readonly state: string
  readonly engine: string
  readonly syft: string | null
  readonly cpus: number
  readonly memoryMiB: number
  readonly scratchBytes: number
  readonly cacheMaxBytes: number
}

const SHA256 = /^[a-f0-9]{64}$/u
const GIB = 1024 ** 3

function integer(name: string, fallback: number, min: number, max: number): number {
  const raw = process.env[name]?.trim() ?? ''
  const value = raw === '' ? fallback : Number(raw)
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be a whole number from ${String(min)} to ${String(max)}.`)
  }
  return value
}

/** A path from the environment; an empty or blank one counts as unset. */
function pathSetting(name: string): string | undefined {
  const value = process.env[name]?.trim() ?? ''
  return value === '' ? undefined : value
}

/** bomscan's data directory, as server/data-dir.ts resolves it. */
function dataDirectory(): string {
  const given = process.env['BOMSCAN_DATA_DIR']?.trim() ?? ''
  return given === '' ? resolve(root, '.data') : resolve(given)
}

/** An empty override disables Syft. Only the default location may be absent. */
function syftPath(): string | null {
  const override = process.env['BOMSCAN_VM_SYFT']?.trim()
  if (override !== undefined) {
    return override === '' ? null : override
  }
  const path = join(root, '.tools/linux-arm64/syft')
  return lstatSync(path, { throwIfNoEntry: false }) === undefined ? null : path
}

function settings(): Settings {
  const scratchGiB = integer('BOMSCAN_VM_SCRATCH_GIB', 32, 4, 1024)
  return {
    // Half the disk at most, so a build that starts at the cap still has room to grow.
    cacheMaxBytes:
      integer(
        'BOMSCAN_VM_CACHE_MAX_GIB',
        Math.min(16, Math.floor(scratchGiB / 2)),
        0,
        scratchGiB - 1,
      ) * GIB,
    cpus: integer('BOMSCAN_VM_CPUS', 4, 1, 64),
    engine: pathSetting('BOMSCAN_VM_ENGINE') ?? join(root, 'engine/bin/linux-arm64/bomscan-engine'),
    // The published kernel is wasm32, and the SDK refuses more than 4 GiB, naming memory64.
    memoryMiB: integer('BOMSCAN_VM_MEMORY_MIB', 3584, 512, 1024 * 1024),
    scratchBytes: scratchGiB * GIB,
    state: resolve(pathSetting('BOMSCAN_VM_DIR') ?? join(dataDirectory(), 'engine-vm')),
    syft: syftPath(),
  }
}

function fields(value: unknown, what: string): ReadonlyMap<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new TypeError(`${what} is not a JSON object.`)
  }
  return new Map(Object.entries(value))
}

function text(map: ReadonlyMap<string, unknown>, key: string, what: string): string {
  const value = map.get(key)
  if (typeof value !== 'string' || value === '') {
    throw new TypeError(`${what} has no ${key}.`)
  }
  return value
}

async function jsonFields(path: string): Promise<ReadonlyMap<string, unknown>> {
  const parsed: unknown = JSON.parse(await readFile(path, 'utf8'))
  return fields(parsed, path)
}

async function pins(): Promise<Pins> {
  const path = join(packageRoot, 'pins.json')
  const pin = await jsonFields(path)
  const distro = fields(pin.get('distro'), `${path} distro`)
  return {
    distro: {
      image: text(distro, 'image', path),
      name: text(distro, 'name', path),
      sha256: text(distro, 'sha256', path),
    },
    kernelSha256: text(pin, 'kernelSha256', path),
    unkernel: text(pin, 'unkernel', path),
  }
}

function identity(info: BigIntStats): string {
  return [info.dev, info.ino, info.size, info.mtimeNs, info.ctimeNs].join(':')
}

/**
 * The file's SHA-256. A full read happens only when the file's stat identity differs from the one
 * recorded with its last full hash; the caller still compares the digest with its pin every time.
 */
async function hashedFile(
  state: string,
  name: 'distro' | 'engine' | 'kernel' | 'syft',
  path: string,
): Promise<string> {
  const directory = join(state, 'tool-hashes')
  const entry = join(directory, `${name}.json`)
  try {
    const cached = await jsonFields(entry)
    const sha256 = text(cached, 'sha256', entry)
    if (
      SHA256.test(sha256) &&
      cached.get('identity') === identity(await stat(path, { bigint: true }))
    ) {
      return sha256
    }
  } catch {
    // A missing or unreadable cache entry needs a fresh hash.
  }

  const file = await open(path, 'r')
  try {
    const before = identity(await file.stat({ bigint: true }))
    const hash = createHash('sha256')
    for await (const chunk of file.createReadStream({ autoClose: false })) {
      hash.update(Buffer.from(chunk))
    }
    const sha256 = hash.digest('hex')
    if (identity(await file.stat({ bigint: true })) === before) {
      const temporary = `${entry}.${randomUUID()}`
      try {
        await mkdir(directory, { recursive: true, mode: 0o700 })
        await writeFile(temporary, JSON.stringify({ identity: before, sha256 }), { mode: 0o600 })
        await rename(temporary, entry)
      } catch {
        // A read-only cache must not prevent verification.
        await rm(temporary, { force: true }).catch(() => null)
      }
    }
    return sha256
  } finally {
    await file.close()
  }
}

/** The two arm64 Syft digests `tools/syft.json` accepts: the patched build's and the release's. */
async function syftPin(): Promise<{ readonly digests: ReadonlySet<string>; version: string }> {
  const path = join(root, 'tools/syft.json')
  const pin = await jsonFields(path)
  const arm64 = fields(pin.get('linuxArm64'), `${path} linuxArm64`)
  return {
    digests: new Set([
      text(fields(arm64.get('upstream'), path), 'executableSha256', path),
      text(fields(arm64.get('build'), path), 'executableSha256', path),
    ]),
    version: text(pin, 'version', path),
  }
}

/**
 * The arm64 engine's identity as `bun run build:engine --platform linux/arm64` recorded it beside
 * the binary, after checking the binary still has the recorded SHA-256.
 */
async function engineIdentity({
  engine,
  state,
}: Settings): Promise<{ sha256: string; version: string }> {
  const record = `${engine}.json`
  let built: ReadonlyMap<string, unknown>
  try {
    built = await jsonFields(record)
  } catch (error) {
    throw new Error(
      `${engine} has no build record at ${record} (run bun run build:engine --platform linux/arm64).`,
      { cause: error },
    )
  }
  const sha = await hashedFile(state, 'engine', engine)
  if (built.get('platform') !== 'linux/arm64' || text(built, 'sha256', record) !== sha) {
    throw new Error(
      `${engine} doesn't match its build record (run bun run build:engine --platform linux/arm64).`,
    )
  }
  return { sha256: sha, version: text(built, 'version', record) }
}

/** The version of the arm64 engine the runner would place, as its build record names it. */
async function engineVersion(config: Settings): Promise<string> {
  return (await engineIdentity(config)).version
}

const MINIMUM_NODE = [24, 11] as const

/** Why this Node can't boot the guest: too old, or without working JSPI. Empty when it can. */
async function hostProblems(): Promise<string[]> {
  const [major = 0, minor = 0] = process.versions.node.split('.').map(Number)
  const old =
    major < MINIMUM_NODE[0] || (major === MINIMUM_NODE[0] && minor < MINIMUM_NODE[1])
      ? [`Node ${MINIMUM_NODE.join('.')} or newer (this is ${process.versions.node})`]
      : []
  const support = await checkSupport()
  return [...old, ...(support.ok ? [] : support.problems)]
}

/** The installed SDK's version, read from its package. */
async function sdkVersion(): Promise<string> {
  const path = join(packageRoot, 'node_modules/unkernel/package.json')
  return text(await jsonFields(path), 'version', path)
}

/** What runs a guest build, each by version or SHA-256: the runner's `runtime` answer. */
interface Identities {
  readonly runtime: 'unkernel'
  readonly platform: 'linux/arm64'
  readonly sdk: { readonly version: string }
  readonly kernel: { readonly sha256: string }
  readonly distro: { readonly image: string; readonly sha256: string }
  readonly engine: { readonly sha256: string; readonly version: string }
  readonly syft?: { readonly sha256: string; readonly version: string }
}

async function syftIdentity({ syft, state }: Settings): Promise<Identities['syft']> {
  if (syft === null) {
    return undefined
  }
  const [sha256, pin] = await Promise.all([hashedFile(state, 'syft', syft), syftPin()])
  if (!pin.digests.has(sha256)) {
    throw new Error(
      `${syft} doesn't match the pinned arm64 Syft (run bun run tools:install --platform linux/arm64).`,
    )
  }
  return { sha256, version: pin.version }
}

/**
 * The identities of what a guest build runs, after checking each against its pin. The kernel and
 * distro are recorded by their pins, which the runner verifies again before every boot.
 */
async function identities(config: Settings): Promise<Identities> {
  const [problems, pin, sdk, engine, syft] = await Promise.all([
    hostProblems(),
    pins(),
    sdkVersion(),
    engineIdentity(config),
    syftIdentity(config),
  ])
  if (problems.length > 0) {
    throw new Error(`This host can't boot the guest: ${problems.join('; ')}.`)
  }
  if (sdk !== pin.unkernel) {
    throw new Error(`The installed unkernel SDK is ${sdk}; the runner pins ${pin.unkernel}.`)
  }
  return {
    distro: { image: pin.distro.image, sha256: pin.distro.sha256 },
    engine,
    kernel: { sha256: pin.kernelSha256 },
    platform: 'linux/arm64',
    runtime: 'unkernel',
    sdk: { version: sdk },
    ...(syft === undefined ? {} : { syft }),
  }
}

export { engineVersion, hashedFile, identities, pins, settings }
export type { Identities, Pins, Settings }
