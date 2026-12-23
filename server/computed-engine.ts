/*
 * The engine as the server runs it for computed SBOMs: where its executables and cache are,
 * whether this host can run its builds, and the identities of the engine and optional Syft.
 * BOMSCAN_ENGINE_RUNTIME=unkernel runs computed builds through engine-vm, the engine inside an
 * unkernel Linux guest, which needs Node 24 with JSPI, Git and flock instead of the checks below.
 * `auto`, the default, picks native when this host passes the native check, else unkernel when the
 * runner works, once per process.
 * In the browser the server already runs in the arm64 guest and calls its engine directly.
 * Local builds need Linux 6.8 or newer with unprivileged user namespaces (rootless overlayfs
 * comes with that kernel), subordinate IDs with `newuidmap` and `newgidmap`, and Git for the build
 * context. When installed, Syft must match the pinned patched build or official release.
 */
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { access, constants, lstat, readFile, realpath, stat } from 'node:fs/promises'
import { arch, platform, release, userInfo } from 'node:os'
import { delimiter, dirname, join, resolve as resolvePath } from 'node:path'

import type { EngineRuntime, RuntimeChoice } from '../shared/computed-model.ts'
import { fields, parse, string } from '../shared/json.ts'
import type { GuestRuntime } from './image-artifacts.ts'

const KERNEL = /^(?<major>\d+)\.(?<minor>\d+)/u
const TRAILING_SLASH = /\/+$/u
const MINIMUM_KERNEL = { major: 6, minor: 8 }
// The engine prints its version and exits; anything slower is not the engine.
const VERSION_TIMEOUT = 10_000
const MINUTE = 60_000
const DEFAULT_BUILD_MINUTES = 60
// setTimeout takes at most a signed 32-bit number of milliseconds.
const MAX_TIMEOUT = 2_147_483_647

/** Operator-controlled trust scope for opt-in read-through Go module proxy caching. */
type GoProxyCacheMode = 'off' | 'repository' | 'owner'

/** How BOMSCAN_ENGINE_RUNTIME selects where computed builds run: one runtime, or `auto`. */
type RuntimeSetting = EngineRuntime | 'auto'

interface DependencyCacheConfig {
  readonly goproxyMode: GoProxyCacheMode
  readonly goproxyUpstream?: string
}

interface ComputedEngine {
  /** The native engine, which remote OCI imports always use. */
  readonly executable: string
  /** Where computed builds run; native when omitted, picked once per process for `auto`. */
  readonly runtime?: RuntimeSetting
  /** engine-vm's executable, which runs computed builds when the runtime is unkernel. */
  readonly runner?: string
  /** Supplied by the browser launcher when this server is already inside the guest. */
  readonly browserGuest?: GuestRuntime
  /** Current repository or service in the refresh's build worker. */
  readonly onBuild?: (description: string | null) => void
  /** Candidate for fallback scans. An empty path disables Syft. */
  readonly syft: string
  /** The engine's persistent OCI, snapshot and SBOM cache. */
  readonly cache: string
  /** `tools/syft.json`, which pins Syft's version and executable checksum. */
  readonly syftPin: string
  /** How long one engine run may take, in milliseconds, before it is stopped as failed. */
  readonly timeout: number
  /** Operator-controlled opt-in dependency cache configuration; disabled when omitted or `off`. */
  readonly depCache?: DependencyCacheConfig
  /** Stops the checkout and engine runs of the refresh this engine computes for. */
  readonly signal?: AbortSignal
  /** Where a repository's build context is fetched from; its GitHub HTTPS remote by default. */
  readonly remote?: (repository: string) => string
}

interface Tool {
  readonly version: string
  readonly sha256: string
}

interface ToolIdentities {
  readonly engine: Tool
  readonly syft?: Tool
  /** The guest's SDK, kernel and image for an unkernel build; omitted for a native one. */
  readonly runtime?: GuestRuntime
}

/** Identify the actual build runtime, even when it was selected automatically. */
function engineLabel(tools: ToolIdentities): string {
  const runtime = tools.runtime === undefined ? 'native' : 'unkernel Wasm'
  return `bomscan-engine ${tools.engine.version} (${runtime})`
}

function parseEngineRuntime(value?: string): RuntimeSetting {
  const normalized = value?.trim().toLowerCase() ?? ''
  if (normalized === '' || normalized === 'auto') {
    return 'auto'
  }
  if (normalized === 'native' || normalized === 'unkernel') {
    return normalized
  }
  throw new Error(
    `BOMSCAN_ENGINE_RUNTIME must be "auto", "native" or "unkernel", got ${JSON.stringify(value)}.`,
  )
}

/** engine-vm's executable: BOMSCAN_ENGINE_VM_PATH when set and non-empty, else the checkout's. */
function runnerPath(root: string, given?: string): string {
  const trimmed = given?.trim() ?? ''
  return trimmed === '' ? join(root, 'engine-vm/src/main.ts') : trimmed
}

function unkernel(engine: ComputedEngine): boolean {
  return engine.runtime === 'unkernel'
}

/** The platform computed builds produce: the guest runs aarch64 user space. */
function computedPlatform(engine: ComputedEngine): string {
  return unkernel(engine) ? 'linux/arm64' : 'linux/amd64'
}

/** Only hosts outside the guest launch engine-vm. */
function computedExecutable(engine: ComputedEngine): string {
  return unkernel(engine) && engine.browserGuest === undefined
    ? (engine.runner ?? engine.executable)
    : engine.executable
}

/**
 * One engine run's limit in milliseconds from BOMSCAN_BUILD_TIMEOUT_MINUTES: 60 minutes when unset.
 * Anything that isn't a positive number fails with the value as given.
 */
function buildTimeout(value?: string): number {
  if (value === undefined) {
    return DEFAULT_BUILD_MINUTES * MINUTE
  }
  const minutes = Number(value)
  if (
    value.trim() === '' ||
    !Number.isFinite(minutes) ||
    minutes <= 0 ||
    minutes * MINUTE > MAX_TIMEOUT
  ) {
    throw new Error(
      `BOMSCAN_BUILD_TIMEOUT_MINUTES must be a positive number of minutes up to ${Math.floor(MAX_TIMEOUT / MINUTE)}, got ${JSON.stringify(value)}.`,
    )
  }
  return minutes * MINUTE
}

function parseGoProxyCacheMode(value?: string): GoProxyCacheMode {
  if (value === undefined) {
    return 'off'
  }
  const normalized = value.trim().toLowerCase()
  if (normalized === '' || normalized === 'off' || normalized === 'false' || normalized === '0') {
    return 'off'
  }
  if (normalized === 'repository' || normalized === 'owner') {
    return normalized
  }
  throw new Error(
    `BOMSCAN_GOPROXY_CACHE must be "off", "repository", or "owner", got ${JSON.stringify(value)}.`,
  )
}

const DEFAULT_GOPROXY_UPSTREAM = 'https://proxy.golang.org'

function parseGoProxyUpstream(value?: string): string | undefined {
  if (value === undefined || value.trim() === '') {
    return undefined
  }
  let parsed: URL
  try {
    parsed = new URL(value.trim())
  } catch {
    throw new Error('BOMSCAN_GOPROXY_UPSTREAM must be a valid http(s) URL.')
  }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.host === '') {
    throw new Error('BOMSCAN_GOPROXY_UPSTREAM must be an http or https URL with a host.')
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('BOMSCAN_GOPROXY_UPSTREAM must not embed credentials.')
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new Error('BOMSCAN_GOPROXY_UPSTREAM must not include a query or fragment.')
  }
  return parsed.toString().replace(TRAILING_SLASH, '')
}

/** Normalized logical Go proxy cache configuration applied to one repository build. */
interface EffectiveGoProxyDepCache {
  readonly scope: string
  readonly upstream: string
}

/** Derives the operator-controlled Go proxy cache trust scope for one repository. */
function depCacheScopeFor(
  depCache: DependencyCacheConfig | undefined,
  repository: string,
): string | undefined {
  const mode = depCache?.goproxyMode ?? 'off'
  if (mode === 'off') {
    return undefined
  }
  const normalized = repository.trim().toLowerCase()
  if (normalized === '') {
    return undefined
  }
  if (mode === 'owner') {
    const slash = normalized.indexOf('/')
    if (slash > 0) {
      return `owner:${normalized.slice(0, slash)}`
    }
  }
  return `repo:${normalized}`
}

/** Derives the canonical logical Go proxy cache identity for one repository, or null when off. */
function effectiveGoProxyDepCache(
  depCache: DependencyCacheConfig | undefined,
  repository: string,
): EffectiveGoProxyDepCache | null {
  const scope = depCacheScopeFor(depCache, repository)
  if (scope === undefined) {
    return null
  }
  const upstream = parseGoProxyUpstream(depCache?.goproxyUpstream) ?? DEFAULT_GOPROXY_UPSTREAM
  return { scope, upstream }
}

function guestRuntime(answer: ReadonlyMap<string, unknown>): GuestRuntime {
  const distro = fields(answer.get('distro'))
  return {
    distro: { image: string(distro.get('image')), sha256: string(distro.get('sha256')) },
    kernel: { sha256: string(fields(answer.get('kernel')).get('sha256')) },
    name: 'unkernel',
    sdk: { version: string(fields(answer.get('sdk')).get('version')) },
  }
}

function runtimeFromEnvironment(
  root: string,
): Pick<ComputedEngine, 'runtime' | 'runner' | 'browserGuest'> {
  if (process.env['BOMSCAN_BROWSER_BUILD'] === '1') {
    try {
      const guest = fields(parse(string(process.env['BOMSCAN_BROWSER_GUEST'])))
      if (guest.get('name') !== 'unkernel') {
        throw new TypeError('Unknown guest runtime.')
      }
      return { browserGuest: guestRuntime(guest), runtime: 'unkernel' }
    } catch (error) {
      throw new Error('BOMSCAN_BROWSER_GUEST must identify the running unkernel guest.', {
        cause: error,
      })
    }
  }
  const runtime = parseEngineRuntime(process.env['BOMSCAN_ENGINE_RUNTIME'])
  return runtime === 'native'
    ? {}
    : { runner: runnerPath(root, process.env['BOMSCAN_ENGINE_VM_PATH']), runtime }
}

/**
 * The engine of a checkout: `engine/bin` and `.tools`, unless BOMSCAN_ENGINE_PATH or
 * BOMSCAN_SYFT_PATH name others, engine-vm for computed builds when BOMSCAN_ENGINE_RUNTIME is
 * `unkernel` or `auto` (BOMSCAN_ENGINE_VM_PATH names another), a cache beside the database unless BOMSCAN_CACHE_DIR names one,
 * the run limit of BOMSCAN_BUILD_TIMEOUT_MINUTES, and opt-in Go module proxy caching from
 * BOMSCAN_GOPROXY_CACHE.
 */
function engineFromEnvironment(root: string, data: string): ComputedEngine {
  const goproxyMode = parseGoProxyCacheMode(process.env['BOMSCAN_GOPROXY_CACHE'])
  const goproxyUpstream = parseGoProxyUpstream(process.env['BOMSCAN_GOPROXY_UPSTREAM'])
  return {
    cache: process.env['BOMSCAN_CACHE_DIR'] ?? join(data, 'engine-cache'),
    ...(goproxyMode === 'off'
      ? {}
      : {
          depCache: {
            goproxyMode,
            ...(goproxyUpstream === undefined ? {} : { goproxyUpstream }),
          },
        }),
    executable: process.env['BOMSCAN_ENGINE_PATH'] ?? join(root, 'engine/bin/bomscan-engine'),
    ...runtimeFromEnvironment(root),
    syft: process.env['BOMSCAN_SYFT_PATH'] ?? join(root, '.tools/syft'),
    syftPin: join(root, 'tools/syft.json'),
    timeout: buildTimeout(process.env['BOMSCAN_BUILD_TIMEOUT_MINUTES']),
  }
}

const hashes = new Map<string, { readonly key: string; readonly sha256: string }>()

/** A file's SHA-256, computed again only when its size or modification time changed. */
async function fileSha256(path: string): Promise<string> {
  const info = await stat(path)
  const key = `${info.size} ${info.mtimeMs}`
  const known = hashes.get(path)
  if (known?.key === key) {
    return known.sha256
  }
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(path)) {
    hash.update(Buffer.from(chunk))
  }
  const sha256 = hash.digest('hex')
  hashes.set(path, { key, sha256 })
  return sha256
}

/** What `bomscan-engine version` prints. */
async function engineVersion(path: string): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    execFile(path, ['version'], { timeout: VERSION_TIMEOUT }, (error, stdout) => {
      if (error === null) {
        resolve(stdout.trim())
      } else {
        reject(new Error(`${path} version failed: ${error.message}`, { cause: error }))
      }
    })
  })
}

async function executable(path: string): Promise<boolean> {
  try {
    await access(path, constants.X_OK)
    return (await stat(path)).isFile()
  } catch {
    return false
  }
}

async function onPath(name: string): Promise<boolean> {
  const directories = (process.env['PATH'] ?? '').split(delimiter).filter((entry) => entry !== '')
  const found = await Promise.all(
    directories.map(async (directory) => await executable(join(directory, name))),
  )
  return found.includes(true)
}

async function readText(path: string): Promise<string | null> {
  try {
    return await readFile(path, 'utf8')
  } catch {
    return null
  }
}

function kernelProblem(): string | null {
  const groups = KERNEL.exec(release())?.groups
  const major = Number(groups?.['major'] ?? 0)
  const minor = Number(groups?.['minor'] ?? 0)
  return major > MINIMUM_KERNEL.major ||
    (major === MINIMUM_KERNEL.major && minor >= MINIMUM_KERNEL.minor)
    ? null
    : `Linux 6.8 or newer for rootless overlayfs (this kernel is ${release()})`
}

/** What `bomscan-engine check-namespaces` answers: null when unprivileged userns works. */
async function probeNamespaces(executablePath: string, cache: string): Promise<string | null> {
  return await new Promise<string | null>((resolve) => {
    execFile(
      executablePath,
      ['check-namespaces', '--cache', cache],
      { timeout: VERSION_TIMEOUT },
      (error, _out, stderr) => {
        if (error === null) {
          resolve(null)
        } else {
          const detail = stderr.trim().split('\n').at(-1) ?? error.message
          resolve(detail)
        }
      },
    )
  })
}

/**
 * Why unprivileged user namespaces are unavailable, read from kernel switches and, under Ubuntu's
 * AppArmor restriction, verified directly via `bomscan-engine check-namespaces` so hosts with an
 * AppArmor profile for `bomscan-engine` succeed without disabling AppArmor globally.
 */
async function namespaceProblem(
  engineExecutable: string,
  cache: string,
  hasEngine: boolean,
): Promise<string | null> {
  const switches = [
    ['/proc/sys/user/max_user_namespaces', (value: string) => Number(value) > 0],
    ['/proc/sys/kernel/unprivileged_userns_clone', (value: string) => value === '1'],
  ] as const
  const [maxUserNs, cloneSwitch, apparmorSwitch] = await Promise.all([
    readText(switches[0][0]),
    readText(switches[1][0]),
    readText('/proc/sys/kernel/apparmor_restrict_unprivileged_userns'),
  ])
  const values = [maxUserNs, cloneSwitch]
  const off = switches.find(([, allows], index) => {
    const value = values[index]
    return value !== null && value !== undefined && !allows(value.trim())
  })
  if (off !== undefined) {
    return `unprivileged user namespaces (${off[0]} disallows them)`
  }
  if (apparmorSwitch !== null && apparmorSwitch.trim() !== '0') {
    if (!hasEngine) {
      return 'unprivileged user namespaces (/proc/sys/kernel/apparmor_restrict_unprivileged_userns disallows them)'
    }
    const detail = await probeNamespaces(engineExecutable, cache)
    return detail === null
      ? null
      : `unprivileged user namespaces (/proc/sys/kernel/apparmor_restrict_unprivileged_userns restricts them: ${detail})`
  }
  return null
}

async function subordinateProblems(): Promise<string[]> {
  const { username, uid } = userInfo()
  const files = ['/etc/subuid', '/etc/subgid']
  const texts = await Promise.all(files.map(async (file) => await readText(file)))
  return files.flatMap((file, index) => {
    const listed = (texts[index] ?? '').split('\n').some((line) => {
      const end = line.indexOf(':')
      return end > 0 && [username, String(uid)].includes(line.slice(0, end))
    })
    return listed ? [] : [`subordinate IDs for ${username} in ${file}`]
  })
}

interface SyftPin {
  readonly version: string
  readonly sourceCommit: string
  readonly patchSha256: string
  readonly gitDescription: string
  readonly upstreamExecutableSha256: string
}

/** What `tools/syft.json` pins for Syft verification. */
async function syftPin(engine: ComputedEngine): Promise<SyftPin> {
  const pin = fields(parse(await readFile(engine.syftPin, 'utf8')))
  const upstream = fields(pin.get('upstream'))
  const patch = fields(pin.get('patch'))
  const build = fields(pin.get('build'))
  return {
    gitDescription: string(build.get('gitDescription')),
    patchSha256: string(patch.get('sha256')),
    sourceCommit: string(upstream.get('sourceCommit')),
    upstreamExecutableSha256: string(upstream.get('executableSha256')),
    version: string(pin.get('version')),
  }
}

function installedSyftPath(engine: ComputedEngine): string {
  return resolvePath(dirname(engine.syftPin), '..', '.tools', 'syft')
}

/**
 * Whether `engine.syft` is the installer-controlled `.tools/syft` beside `engine.syftPin`'s
 * checkout root, with both the binary and `.tools/syft.provenance.json` regular files inside that
 * directory rather than symlinks or an arbitrary override path.
 */
async function isInstalledLocalSyft(engine: ComputedEngine): Promise<boolean> {
  const pinRoot = resolvePath(dirname(engine.syftPin), '..')
  const expectedPath = installedSyftPath(engine)
  if (resolvePath(engine.syft) !== expectedPath) {
    return false
  }
  const provenancePath = `${expectedPath}.provenance.json`
  try {
    const [binaryStat, provenanceStat, realRoot, realBinary, realProvenance] = await Promise.all([
      lstat(expectedPath),
      lstat(provenancePath),
      realpath(pinRoot),
      realpath(expectedPath),
      realpath(provenancePath),
    ])
    if (!binaryStat.isFile() || !provenanceStat.isFile()) {
      return false
    }
    const expectedRealTools = join(realRoot, '.tools')
    return (
      realBinary === join(expectedRealTools, 'syft') &&
      realProvenance === join(expectedRealTools, 'syft.provenance.json')
    )
  } catch {
    return false
  }
}

/**
 * Whether `engine.syft` has verified provenance without executing it: either its SHA-256 matches
 * the official upstream release checksum (allowed at any path, including `BOMSCAN_SYFT_PATH`), or
 * it is the installer-controlled `.tools/syft` paired with a matching `.tools/syft.provenance.json`
 * written by `bun run tools:install`.
 */
async function matchesSyftPin(
  engine: ComputedEngine,
  pin: SyftPin,
  digest: string,
): Promise<boolean> {
  if (digest === pin.upstreamExecutableSha256) {
    return true
  }
  if (!(await isInstalledLocalSyft(engine))) {
    return false
  }
  const provenanceText = await readText(`${engine.syft}.provenance.json`)
  if (provenanceText === null) {
    return false
  }
  try {
    const provenance = fields(parse(provenanceText))
    return (
      provenance.get('kind') === 'patched' &&
      provenance.get('version') === pin.version &&
      provenance.get('sourceCommit') === pin.sourceCommit &&
      provenance.get('patchSha256') === pin.patchSha256 &&
      provenance.get('gitDescription') === pin.gitDescription &&
      provenance.get('executableSha256') === digest
    )
  } catch {
    return false
  }
}

/** A missing default installation is allowed. A configured or installed binary must verify. */
type SyftCheck = { readonly problem: string } | { readonly problem: null; readonly tool?: Tool }

/**
 * Checks `engine.syft` against its pin without executing it. A pin or binary that can't be read is
 * a problem like any other, so it doesn't hide the rest of the native check.
 */
async function checkSyft(engine: ComputedEngine): Promise<SyftCheck> {
  if (engine.syft === '') {
    return { problem: null }
  }
  if (!(await executable(engine.syft))) {
    // lstat distinguishes absence from a dangling link or a non-executable installation.
    if (resolvePath(engine.syft) === installedSyftPath(engine)) {
      try {
        await lstat(engine.syft)
      } catch (error) {
        if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
          return { problem: null }
        }
      }
    }
    return { problem: `the pinned Syft at ${engine.syft} (run bun run tools:install)` }
  }
  try {
    const [pin, digest] = await Promise.all([syftPin(engine), fileSha256(engine.syft)])
    return (await matchesSyftPin(engine, pin, digest))
      ? { problem: null, tool: { sha256: digest, version: pin.version } }
      : {
          problem: `Syft ${pin.version} (${pin.gitDescription}) installed by bun run tools:install or matching the pinned official checksum`,
        }
  } catch (error) {
    return {
      problem: `a readable Syft and pin at ${engine.syftPin} (${error instanceof Error ? error.message : String(error)})`,
    }
  }
}

async function syftProblem(engine: ComputedEngine): Promise<string | null> {
  return (await checkSyft(engine)).problem
}

/** What engine-vm's `runtime` answers: what a guest build runs, each checked against its pin. */
interface RunnerIdentities extends ToolIdentities {
  readonly runtime: GuestRuntime
}

function tool(value: unknown): Tool {
  const entry = fields(value)
  return { sha256: string(entry.get('sha256')), version: string(entry.get('version')) }
}

/** Asks engine-vm what a guest build runs; it verifies the SDK, Syft and engine as it answers. */
async function runnerIdentities(runner: string): Promise<RunnerIdentities> {
  const stdout = await new Promise<string>((resolve, reject) => {
    execFile(runner, ['runtime'], { timeout: VERSION_TIMEOUT }, (error, out, stderr) => {
      if (error === null) {
        resolve(out)
      } else {
        const detail = stderr.trim().split('\n').at(-1) ?? ''
        reject(new Error(detail === '' ? `${runner} runtime failed: ${error.message}` : detail))
      }
    })
  })
  const answer = fields(parse(stdout))
  if (answer.get('runtime') !== 'unkernel' || answer.get('platform') !== 'linux/arm64') {
    throw new Error(`${runner} runtime answered an unexpected runtime.`)
  }
  return {
    engine: tool(answer.get('engine')),
    runtime: guestRuntime(answer),
    ...(answer.has('syft') ? { syft: tool(answer.get('syft')) } : {}),
  }
}

/** Why engine-vm can't answer `runtime`, or null when it can. */
async function runnerProblem(runner: string): Promise<string | null> {
  try {
    await runnerIdentities(runner)
    return null
  } catch (error) {
    return `a working unkernel runner (${error instanceof Error ? error.message : String(error)})`
  }
}

/** What this host lacks to run computed builds in an unkernel guest. */
async function missingUnkernelPrerequisites(engine: ComputedEngine): Promise<string[]> {
  const runner = engine.runner ?? ''
  const [found, node, git, flock] = await Promise.all([
    executable(runner),
    onPath('node'),
    onPath('git'),
    onPath('flock'),
  ])
  const probe = found && node ? await runnerProblem(runner) : null
  return [
    found ? null : `the unkernel runner at ${runner} (run bun install in engine-vm)`,
    node ? null : 'Node 24 or newer with JSPI on PATH',
    git ? null : 'Git on PATH',
    flock ? null : 'flock on PATH',
    probe,
  ].filter((problem) => problem !== null)
}

/**
 * What this host lacks to build with the native engine, each named; empty when nothing is missing.
 * The check reads the kernel's settings and files only, probing `bomscan-engine check-namespaces`
 * only when AppArmor restricts unprivileged user namespaces.
 */
async function missingLocalPrerequisites(engine: ComputedEngine): Promise<string[]> {
  const browser = engine.browserGuest !== undefined
  if (platform() !== 'linux' || arch() !== (browser ? 'arm64' : 'x64')) {
    return [`Linux on ${browser ? 'arm64' : 'amd64'} (this server runs on ${platform()} ${arch()})`]
  }
  const engineFound = await executable(engine.executable)
  const [namespaces, subordinate, uidmap, gidmap, git, flock, syft] = await Promise.all([
    namespaceProblem(engine.executable, engine.cache, engineFound),
    subordinateProblems(),
    onPath('newuidmap'),
    onPath('newgidmap'),
    onPath('git'),
    onPath('flock'),
    syftProblem(engine),
  ])
  return [
    kernelProblem(),
    namespaces,
    ...subordinate,
    uidmap ? null : 'newuidmap on PATH',
    gidmap ? null : 'newgidmap on PATH',
    git ? null : 'Git on PATH',
    flock ? null : 'flock on PATH',
    engineFound ? null : `the engine at ${engine.executable} (run bun run build:engine)`,
    syft,
  ].filter((problem) => problem !== null)
}

/** What this host lacks to run computed builds with `runtime`. */
async function missingFor(engine: ComputedEngine, runtime: EngineRuntime): Promise<string[]> {
  return runtime === 'unkernel' && engine.browserGuest === undefined
    ? await missingUnkernelPrerequisites(engine)
    : await missingLocalPrerequisites(engine)
}

/**
 * What this host lacks for `runtime`, where a check that throws anyway, such as an unreadable file,
 * counts as that runtime's one problem, so `auto` can still try the other and keeps no rejection.
 */
async function checkedFor(engine: ComputedEngine, runtime: EngineRuntime): Promise<string[]> {
  try {
    return await missingFor(engine, runtime)
  } catch (error) {
    return [
      `a ${runtime} check that completes (${error instanceof Error ? error.message : String(error)})`,
    ]
  }
}

/** `auto`'s answer: native when this host passes the native check, else unkernel when it works. */
async function pickRuntime(engine: ComputedEngine): Promise<RuntimeChoice> {
  const native = await checkedFor(engine, 'native')
  if (native.length === 0) {
    return { missing: [], nativeMissing: [], picked: 'auto', runtime: 'native' }
  }
  const guest = await checkedFor(engine, 'unkernel')
  if (guest.length === 0) {
    return { missing: [], nativeMissing: native, picked: 'auto', runtime: 'unkernel' }
  }
  return {
    missing: [
      { missing: native, runtime: 'native' },
      { missing: guest, runtime: 'unkernel' },
    ],
    nativeMissing: [],
    picked: 'auto',
    runtime: null,
  }
}

// `auto`'s answer for each engine configuration, so a process keeps one runtime and platform.
const picks = new Map<string, Promise<RuntimeChoice>>()

/**
 * Where computed builds run and what keeps them from running. A configured runtime is checked on
 * every call; `auto` checks once per process and answers every later call from that result, so a
 * runtime that becomes usable later takes effect after a restart.
 */
async function runtimeChoice(engine: ComputedEngine): Promise<RuntimeChoice> {
  if (engine.runtime === 'auto') {
    const key = JSON.stringify([engine.executable, engine.runner, engine.syft, engine.syftPin])
    const known = picks.get(key)
    if (known !== undefined) {
      return await known
    }
    const pick = pickRuntime(engine)
    picks.set(key, pick)
    return await pick
  }
  const runtime = engine.runtime ?? 'native'
  const missing = await missingFor(engine, runtime)
  return {
    missing: missing.length === 0 ? [] : [{ missing, runtime }],
    nativeMissing: [],
    picked: 'configured',
    runtime,
  }
}

/**
 * What keeps computed builds from running, each named; empty when nothing does. When `auto` found
 * neither runtime usable, each problem names the runtime that lacks it.
 */
async function missingPrerequisites(engine: ComputedEngine): Promise<string[]> {
  const { missing } = await runtimeChoice(engine)
  return missing.length === 1
    ? [...(missing[0]?.missing ?? [])]
    : missing.flatMap((group) => group.missing.map((problem) => `${group.runtime}: ${problem}`))
}

/** The engine with `auto` replaced by the runtime this process picked. */
async function chosenEngine(engine: ComputedEngine): Promise<ComputedEngine> {
  if (engine.runtime !== 'auto') {
    return engine
  }
  const { runtime } = await runtimeChoice(engine)
  if (runtime === null) {
    throw new Error('this server has no engine runtime it can build with')
  }
  return { ...engine, runtime }
}

/**
 * The engine's version and checksum and those of any available fallback. Syft is
 * checked against its pin here again, because the prerequisite check that verified it may be this
 * process's stored `auto` choice; the runner verifies its own tools as it answers.
 */
async function toolIdentities(given: ComputedEngine): Promise<ToolIdentities> {
  const engine = await chosenEngine(given)
  if (unkernel(engine) && engine.browserGuest === undefined) {
    const tools = await runnerIdentities(engine.runner ?? '')
    return engine.syft === '' ? { engine: tools.engine, runtime: tools.runtime } : tools
  }
  // Records the digest that passed the check, not a second read of a file that may have changed.
  const syft = await checkSyft(engine)
  if (syft.problem !== null) {
    throw new Error(`the build needs ${syft.problem}`)
  }
  const [version, engineSha256] = await Promise.all([
    engineVersion(engine.executable),
    fileSha256(engine.executable),
  ])
  return {
    engine: { sha256: engineSha256, version },
    ...(engine.browserGuest === undefined ? {} : { runtime: engine.browserGuest }),
    ...(syft.tool === undefined ? {} : { syft: syft.tool }),
  }
}

export {
  chosenEngine,
  computedExecutable,
  computedPlatform,
  DEFAULT_GOPROXY_UPSTREAM,
  depCacheScopeFor,
  effectiveGoProxyDepCache,
  engineFromEnvironment,
  engineLabel,
  missingPrerequisites,
  runtimeChoice,
  toolIdentities,
}
export type { ComputedEngine, EffectiveGoProxyDepCache, ToolIdentities }
