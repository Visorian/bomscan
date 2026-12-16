/*
 * `bun run tools:install`: builds the Syft that tools/syft.json pins from its upstream commit and
 * verified lazy-license patch using the host's native Go into .tools/syft, verifies the compiled
 * executable, and writes `.tools/syft.provenance.json` binding its SHA-256 to the pinned inputs.
 * `--from FILE` installs an official release binary matching `upstream.executableSha256` without
 * executing it.
 *
 * `--platform linux/arm64` does the same for the unkernel guest's Syft in `.tools/linux-arm64/syft`,
 * cross-built with exactly `linuxArm64.build.goVersion`. An arm64 binary can't run on the host that
 * builds it, so it is accepted only by its pinned executable SHA-256, or the official release's.
 */
import { execFile, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmod,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  writeFile,
} from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import pin from './syft.json' with { type: 'json' }

const target = fileURLToPath(new URL('../.tools/syft', import.meta.url))
const arm64Target = fileURLToPath(new URL('../.tools/linux-arm64/syft', import.meta.url))
const provenanceTarget = `${target}.provenance.json`
const GO_VERSION = /^go(?<major>\d+)\.(?<minor>\d+)(?:\.(?<patch>\d+))?/u
const MIN_VERSION = /^(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)$/u
const VERSION_TIMEOUT = 10_000

interface Provenance {
  readonly executableSha256: string
  readonly gitDescription: string | null
  readonly goVersion: string
  readonly kind: 'official' | 'patched'
  readonly patchSha256: string | null
  readonly sourceCommit: string
  readonly version: string
}

function jsonObject(text: string): ReadonlyMap<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(text)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return null
    }
    return new Map(Object.entries(parsed))
  } catch {
    return null
  }
}

async function sha256(file: string): Promise<string | null> {
  try {
    return createHash('sha256')
      .update(await readFile(file))
      .digest('hex')
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
      return null
    }
    throw error
  }
}

async function capture(
  command: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    execFile(command, args, { env, timeout: VERSION_TIMEOUT }, (error, stdout) => {
      if (error === null) {
        resolve(stdout.trim())
      } else {
        reject(new Error(`${command} ${args.join(' ')} failed: ${error.message}`, { cause: error }))
      }
    })
  })
}

async function run(
  command: string,
  args: readonly string[],
  cwd: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<void> {
  const status = await new Promise<number | null>((resolve, reject) => {
    const child = spawn(command, args, { cwd, env, stdio: ['ignore', 'inherit', 'inherit'] })
    child.once('error', reject)
    child.once('exit', resolve)
  })
  if (status !== 0) {
    throw new Error(`${command} failed with exit code ${String(status)}.`)
  }
}

function parseSemver(version: string, pattern: RegExp): [number, number, number] | null {
  const groups = pattern.exec(version)?.groups
  if (groups?.['major'] === undefined || groups['minor'] === undefined) {
    return null
  }
  return [Number(groups['major']), Number(groups['minor']), Number(groups['patch'] ?? '0')]
}

function versionAtLeast(
  actual: readonly [number, number, number],
  minimum: readonly [number, number, number],
): boolean {
  for (const index of [0, 1, 2] as const) {
    if (actual[index] !== minimum[index]) {
      return actual[index] > minimum[index]
    }
  }
  return true
}

async function assertNativeGo(): Promise<string> {
  const raw = await capture('go', ['env', 'GOVERSION'], {
    ...process.env,
    GOTOOLCHAIN: 'local',
  })
  const actual = parseSemver(raw, GO_VERSION)
  const minimum = parseSemver(pin.build.minGoVersion, MIN_VERSION)
  if (actual === null || minimum === null) {
    throw new Error(`Unable to parse Go version ${JSON.stringify(raw)}.`)
  }
  if (!versionAtLeast(actual, minimum)) {
    throw new Error(
      `Syft ${pin.version} requires native Go ${pin.build.minGoVersion} or newer; found ${raw}.`,
    )
  }
  return raw
}

async function isRegularFile(file: string): Promise<boolean> {
  try {
    return (await lstat(file)).isFile()
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
      return false
    }
    throw error
  }
}

/**
 * Verifies the installer-controlled `.tools/syft` binary purely by official digest or matching
 * `.tools/syft.provenance.json`, without following symlinks or executing it.
 */
async function readInstalledProvenance(): Promise<Provenance | null> {
  if (!(await isRegularFile(target))) {
    return null
  }
  const executableSha256 = await sha256(target)
  if (executableSha256 === null) {
    return null
  }
  if (executableSha256 === pin.upstream.executableSha256) {
    return {
      executableSha256,
      gitDescription: null,
      goVersion: 'upstream-release',
      kind: 'official',
      patchSha256: null,
      sourceCommit: pin.upstream.sourceCommit,
      version: pin.version,
    }
  }
  if (!(await isRegularFile(provenanceTarget))) {
    return null
  }
  const raw = await readFile(provenanceTarget, 'utf8')
  const saved = jsonObject(raw)
  if (saved === null) {
    return null
  }
  const goVersion = saved.get('goVersion')
  if (
    saved.get('kind') === 'patched' &&
    saved.get('version') === pin.version &&
    saved.get('sourceCommit') === pin.upstream.sourceCommit &&
    saved.get('patchSha256') === pin.patch.sha256 &&
    saved.get('gitDescription') === pin.build.gitDescription &&
    saved.get('executableSha256') === executableSha256 &&
    typeof goVersion === 'string' &&
    goVersion !== ''
  ) {
    return {
      executableSha256,
      gitDescription: pin.build.gitDescription,
      goVersion,
      kind: 'patched',
      patchSha256: pin.patch.sha256,
      sourceCommit: pin.upstream.sourceCommit,
      version: pin.version,
    }
  }
  return null
}

/** Checks version metadata of the patched binary just compiled from the pinned source and patch. */
async function assertPatchedVersionMetadata(binary: string): Promise<string> {
  const stdout = await capture(binary, ['version', '-o', 'json'])
  const info = jsonObject(stdout)
  if (
    info === null ||
    info.get('application') !== 'syft' ||
    info.get('version') !== pin.version ||
    info.get('gitCommit') !== pin.upstream.sourceCommit ||
    info.get('gitDescription') !== pin.build.gitDescription
  ) {
    throw new Error(
      'Compiled Syft executable did not report the pinned version, commit, and description.',
    )
  }
  const rawGo = info.get('goVersion')
  return typeof rawGo === 'string' && rawGo !== '' ? rawGo : 'unknown'
}

async function writeAtomic(destination: string, content: string): Promise<void> {
  const temporary = `${destination}.${String(process.pid)}`
  try {
    await writeFile(temporary, content, 'utf8')
    await rename(temporary, destination)
  } finally {
    await rm(temporary, { force: true })
  }
}

async function installVerified(source: string, provenance: Provenance | null): Promise<void> {
  await mkdir(path.dirname(target), { recursive: true })
  const temporary = `${target}.${String(process.pid)}`
  try {
    await copyFile(source, temporary)
    await chmod(temporary, 0o755)
    await rename(temporary, target)
  } finally {
    await rm(temporary, { force: true })
  }
  if (provenance === null) {
    await rm(provenanceTarget, { force: true })
    console.log(`Installed official Syft ${pin.version}.`)
  } else {
    await writeAtomic(provenanceTarget, `${JSON.stringify(provenance, null, 2)}\n`)
    console.log(
      `Installed Syft ${pin.version} with the pinned lazy-license patch (${provenance.goVersion}).`,
    )
  }
}

async function installFrom(source: string): Promise<void> {
  if ((await sha256(source)) !== pin.upstream.executableSha256) {
    throw new Error(
      `Syft executable checksum mismatch: --from only accepts the official release matching ${pin.upstream.executableSha256}.`,
    )
  }
  await installVerified(source, null)
}

/**
 * Compiles the pinned source with the recorded patch into a scratch directory and hands the binary
 * to `install` before the directory is removed.
 */
async function compile(
  environment: Readonly<Record<string, string>>,
  install: (binary: string) => Promise<void>,
): Promise<void> {
  const scratch = await mkdtemp(path.join(tmpdir(), 'bomscan-syft-'))
  try {
    const patch = fileURLToPath(new URL(pin.patch.file, import.meta.url))
    if ((await sha256(patch)) !== pin.patch.sha256) {
      throw new Error('Syft patch checksum mismatch.')
    }
    await run('git', ['init', '--quiet'], scratch)
    await run('git', ['remote', 'add', 'origin', pin.upstream.source], scratch)
    await run(
      'git',
      ['fetch', '--quiet', '--depth', '1', 'origin', pin.upstream.sourceCommit],
      scratch,
    )
    await run('git', ['checkout', '--quiet', '--detach', 'FETCH_HEAD'], scratch)
    await run('git', ['apply', patch], scratch)
    const binary = path.join(scratch, 'syft-binary')
    const args = pin.build.arguments.slice(1)
    const output = args.indexOf('-o')
    if (output === -1) {
      throw new Error('The pinned build recipe has no output.')
    }
    args[output + 1] = binary
    await run('go', args, scratch, { ...process.env, ...environment })
    await install(binary)
  } finally {
    await rm(scratch, { force: true, recursive: true })
  }
}

async function build(): Promise<void> {
  await assertNativeGo()
  await compile(pin.build.environment, async (binary) => {
    const executableSha256 = await sha256(binary)
    if (executableSha256 === null) {
      throw new Error('Compiled Syft executable is missing.')
    }
    const goVersion = await assertPatchedVersionMetadata(binary)
    await installVerified(binary, {
      executableSha256,
      gitDescription: pin.build.gitDescription,
      goVersion,
      kind: 'patched',
      patchSha256: pin.patch.sha256,
      sourceCommit: pin.upstream.sourceCommit,
      version: pin.version,
    })
  })
}

const arm64 = pin.linuxArm64
const arm64Digests = new Set([arm64.upstream.executableSha256, arm64.build.executableSha256])

/**
 * Installs an arm64 binary: copies it first and checks the copy against `expected`, so the bytes
 * installed are the bytes verified, even if the source changes meanwhile.
 */
async function installArm64(source: string, expected: string, what: string): Promise<void> {
  await mkdir(path.dirname(arm64Target), { recursive: true })
  const temporary = `${arm64Target}.${String(process.pid)}`
  try {
    await copyFile(source, temporary)
    const digest = await sha256(temporary)
    if (digest !== expected) {
      throw new Error(
        `arm64 Syft checksum mismatch: ${digest ?? 'missing'} is not the ${what} ${expected}.`,
      )
    }
    await chmod(temporary, 0o755)
    await rename(temporary, arm64Target)
  } finally {
    await rm(temporary, { force: true })
  }
  console.log(`Installed the ${what} of Syft ${pin.version} for ${arm64.platform}.`)
}

async function buildArm64(): Promise<void> {
  const goVersion = await capture('go', ['env', 'GOVERSION'], {
    ...process.env,
    GOTOOLCHAIN: 'local',
  })
  if (goVersion !== arm64.build.goVersion) {
    throw new Error(
      `The pinned arm64 Syft build needs exactly ${arm64.build.goVersion}, because the binary embeds the compiler version; found ${goVersion}. Install the official release with --from instead.`,
    )
  }
  const omitted = new Set<string>(arm64.build.omitEnvironment)
  const environment = Object.fromEntries(
    Object.entries({ ...pin.build.environment, ...arm64.build.environment }).filter(
      ([name]) => !omitted.has(name),
    ),
  )
  await compile(environment, async (binary) => {
    await installArm64(binary, arm64.build.executableSha256, 'pinned patched build')
  })
}

async function arm64Installed(): Promise<boolean> {
  if (!(await isRegularFile(arm64Target))) {
    return false
  }
  const digest = await sha256(arm64Target)
  return digest !== null && arm64Digests.has(digest)
}

const USAGE =
  'Usage: bun run tools:install [--platform linux/arm64] [--from OFFICIAL_SYFT_EXECUTABLE]'
const args = process.argv.slice(2)
const platformAt = args.indexOf('--platform')
const platform = platformAt === -1 ? pin.platform : args[platformAt + 1]
if (platformAt !== -1) {
  args.splice(platformAt, 2)
}
const [flag, supplied] = args
const from = args.length === 2 && flag === '--from' && supplied !== undefined ? supplied : null
if (args.length > 0 && from === null) {
  throw new Error(USAGE)
}
if (platform === arm64.platform) {
  if (from !== null) {
    await installArm64(path.resolve(from), arm64.upstream.executableSha256, 'official release')
  } else if (await arm64Installed()) {
    console.log(`Pinned Syft for ${arm64.platform} is already installed.`)
  } else {
    await buildArm64()
  }
} else if (platform !== pin.platform) {
  throw new Error(USAGE)
} else if (process.platform !== 'linux' || process.arch !== 'x64') {
  throw new Error(`The pinned Syft build targets ${pin.platform}.`)
} else if (from !== null) {
  await installFrom(path.resolve(from))
} else if ((await readInstalledProvenance()) === null) {
  await build()
} else {
  console.log('Pinned Syft is already installed.')
}
