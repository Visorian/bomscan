import { createHash } from 'node:crypto'
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { arch, platform, tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { fields, parse, string } from '../shared/json.ts'
import {
  computedExecutable,
  computedPlatform,
  DEFAULT_GOPROXY_UPSTREAM,
  depCacheScopeFor,
  effectiveGoProxyDepCache,
  engineFromEnvironment,
  missingPrerequisites,
  runtimeChoice,
  toolIdentities,
} from './computed-engine.ts'
import type { ComputedEngine } from './computed-engine.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const syftPinPath = join(root, 'tools/syft.json')
const SHA256_HEX = /^[a-f0-9]{64}$/u

const tempDirs: string[] = []

afterEach(async () => {
  vi.unstubAllEnvs()
  await Promise.all(
    tempDirs.splice(0).map(async (dir) => {
      await rm(dir, { force: true, recursive: true })
    }),
  )
})

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'bomscan-computed-engine-test-'))
  tempDirs.push(dir)
  return dir
}

async function writeScript(path: string, body: string): Promise<void> {
  await writeFile(path, `#!/usr/bin/env bash\nset -euo pipefail\n${body}\n`, 'utf8')
  await chmod(path, 0o755)
}

async function sha256(path: string): Promise<string> {
  return createHash('sha256')
    .update(await readFile(path))
    .digest('hex')
}

async function makeCheckoutFixture(upstreamExecutableSha256?: string): Promise<{
  readonly dir: string
  readonly fakeEngine: string
  readonly installedSyft: string
  readonly pinFile: string
}> {
  const dir = await makeTempDir()
  await mkdir(join(dir, 'tools'), { recursive: true })
  await mkdir(join(dir, '.tools'), { recursive: true })
  const pinFile = join(dir, 'tools/syft.json')
  if (upstreamExecutableSha256 === undefined) {
    await copyFile(syftPinPath, pinFile)
  } else {
    const raw = await readFile(syftPinPath, 'utf8')
    const pin = fields(parse(raw))
    const upstream = fields(pin.get('upstream'))
    const replaced = raw.replace(string(upstream.get('executableSha256')), upstreamExecutableSha256)
    await writeFile(pinFile, replaced, 'utf8')
  }
  const fakeEngine = join(dir, 'bomscan-engine')
  await writeScript(fakeEngine, 'if [[ "$1" == "version" ]]; then echo "0.1.0"; else exit 0; fi')
  return {
    dir,
    fakeEngine,
    installedSyft: join(dir, '.tools/syft'),
    pinFile,
  }
}

async function writeMatchingProvenance(
  syftPath: string,
  pinFile: string,
  digest: string,
): Promise<void> {
  const pin = fields(parse(await readFile(pinFile, 'utf8')))
  const upstream = fields(pin.get('upstream'))
  const patch = fields(pin.get('patch'))
  const build = fields(pin.get('build'))
  await writeFile(
    `${syftPath}.provenance.json`,
    `${JSON.stringify({
      executableSha256: digest,
      gitDescription: string(build.get('gitDescription')),
      goVersion: 'go1.26.9',
      kind: 'patched',
      patchSha256: string(patch.get('sha256')),
      sourceCommit: string(upstream.get('sourceCommit')),
      version: string(pin.get('version')),
    })}\n`,
    'utf8',
  )
}

function makeEngine(
  directory: string,
  executable: string,
  syft: string,
  syftPin: string,
): ComputedEngine {
  return {
    cache: join(directory, 'cache'),
    executable,
    syft,
    syftPin,
    timeout: 60_000,
  }
}

describe('computed-engine Syft verification', () => {
  it('can compute with just the engine when the optional Syft installation and pin are absent', async () => {
    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    await rm(pinFile)
    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    expect((await missingPrerequisites(engine)).filter((p) => p.includes('Syft'))).toStrictEqual([])
    await expect(toolIdentities(engine)).resolves.toStrictEqual({
      engine: { sha256: await sha256(fakeEngine), version: '0.1.0' },
    })
  })

  it('disables the installed fallback when BOMSCAN_SYFT_PATH is empty', async () => {
    const { dir, fakeEngine, installedSyft } = await makeCheckoutFixture()
    await writeScript(installedSyft, 'exit 1')
    vi.stubEnv('BOMSCAN_ENGINE_RUNTIME', 'native')
    vi.stubEnv('BOMSCAN_ENGINE_PATH', fakeEngine)
    vi.stubEnv('BOMSCAN_SYFT_PATH', '')
    const engine = engineFromEnvironment(dir, dir)
    await expect(toolIdentities(engine)).resolves.not.toHaveProperty('syft')
  })

  it('accepts an installer-controlled .tools/syft with matching provenance without executing it', async () => {
    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    const marker = join(dir, 'executed')
    const pin = fields(parse(await readFile(pinFile, 'utf8')))

    await writeScript(installedSyft, `touch ${JSON.stringify(marker)}\nexit 99`)
    const digest = await sha256(installedSyft)
    await writeMatchingProvenance(installedSyft, pinFile, digest)

    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    const missing = await missingPrerequisites(engine)
    expect(missing.filter((problem) => problem.includes('Syft'))).toStrictEqual([])
    await expect(readFile(marker)).rejects.toThrow('ENOENT')

    const ids = await toolIdentities(engine)
    expect(ids.engine.version).toBe('0.1.0')
    expect(ids.syft?.version).toBe(string(pin.get('version')))
    expect(ids.syft?.sha256).toBe(digest)
    expect(ids.syft?.sha256).toMatch(SHA256_HEX)
  })

  it('rejects an override path outside .tools/syft even with a matching sidecar without executing it', async () => {
    const { dir, fakeEngine, pinFile } = await makeCheckoutFixture()
    const overrideSyft = join(dir, 'external-syft')
    const marker = join(dir, 'executed')

    await writeScript(overrideSyft, `touch ${JSON.stringify(marker)}\nexit 99`)
    await writeMatchingProvenance(overrideSyft, pinFile, await sha256(overrideSyft))

    const engine = makeEngine(dir, fakeEngine, overrideSyft, pinFile)
    const missing = await missingPrerequisites(engine)
    expect(missing.some((problem) => problem.includes('Syft'))).toBe(true)
    await expect(readFile(marker)).rejects.toThrow('ENOENT')
  })

  it('accepts an override path matching the pinned official release checksum without executing it', async () => {
    const externalDir = await makeTempDir()
    const officialSyft = join(externalDir, 'official-syft')
    const marker = join(externalDir, 'executed')
    await writeScript(officialSyft, `touch ${JSON.stringify(marker)}\nexit 99`)
    const officialDigest = await sha256(officialSyft)

    const { dir, fakeEngine, pinFile } = await makeCheckoutFixture(officialDigest)
    const engine = makeEngine(dir, fakeEngine, officialSyft, pinFile)
    const missing = await missingPrerequisites(engine)
    expect(missing.filter((problem) => problem.includes('Syft'))).toStrictEqual([])
    await expect(readFile(marker)).rejects.toThrow('ENOENT')
  })

  it('rejects a symlinked .tools/syft escaping the installer directory without executing it', async () => {
    const externalDir = await makeTempDir()
    const externalSyft = join(externalDir, 'syft')
    const marker = join(externalDir, 'executed')
    await writeScript(externalSyft, `touch ${JSON.stringify(marker)}\nexit 99`)

    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    await symlink(externalSyft, installedSyft)
    await writeMatchingProvenance(installedSyft, pinFile, await sha256(externalSyft))

    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    const missing = await missingPrerequisites(engine)
    expect(missing.some((problem) => problem.includes('Syft'))).toBe(true)
    await expect(readFile(marker)).rejects.toThrow('ENOENT')
  })

  it('rejects a tampered or unverified .tools/syft without executing it', async () => {
    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    const marker = join(dir, 'executed')

    await writeScript(installedSyft, `touch ${JSON.stringify(marker)}\nexit 0`)
    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    expect((await missingPrerequisites(engine)).some((problem) => problem.includes('Syft'))).toBe(
      true,
    )

    await writeMatchingProvenance(installedSyft, pinFile, '0'.repeat(64))
    expect((await missingPrerequisites(engine)).some((problem) => problem.includes('Syft'))).toBe(
      true,
    )
    await expect(readFile(marker)).rejects.toThrow('ENOENT')
  })

  it('checks Syft against its pin again when reading the identities a build records', async () => {
    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    const marker = join(dir, 'executed')
    await writeScript(installedSyft, 'exit 0')
    await writeMatchingProvenance(installedSyft, pinFile, await sha256(installedSyft))
    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    await expect(toolIdentities(engine)).resolves.toMatchObject({
      syft: { sha256: await sha256(installedSyft) },
    })

    // Replaced in place after the prerequisite check, which `auto` does not repeat.
    await writeScript(installedSyft, `touch ${JSON.stringify(marker)}\nexit 0`)
    await expect(toolIdentities(engine)).rejects.toThrow('the build needs Syft')
    await expect(readFile(marker)).rejects.toThrow('ENOENT')
  })

  it('reports missing flock on PATH during host preflight', async () => {
    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    await writeScript(installedSyft, 'exit 0')
    await writeMatchingProvenance(installedSyft, pinFile, await sha256(installedSyft))

    const emptyPath = join(dir, 'empty-bin')
    await mkdir(emptyPath)
    vi.stubEnv('PATH', emptyPath)

    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    const missing = await missingPrerequisites(engine)
    expect(missing).toContain('flock on PATH')
  })

  it('parses operator-controlled Go module proxy cache settings and derives isolated trust scopes', () => {
    vi.stubEnv('BOMSCAN_GOPROXY_CACHE', '')
    vi.stubEnv('BOMSCAN_GOPROXY_UPSTREAM', '')
    const disabled = engineFromEnvironment('/repo', '/data')
    expect(disabled.depCache).toBeUndefined()
    expect(depCacheScopeFor(disabled.depCache, 'Visorian/bomscan')).toBeUndefined()

    vi.stubEnv('BOMSCAN_GOPROXY_CACHE', 'repository')
    vi.stubEnv('BOMSCAN_GOPROXY_UPSTREAM', 'https://proxy.example.test/')
    const perRepo = engineFromEnvironment('/repo', '/data')
    expect(perRepo.depCache).toStrictEqual({
      goproxyMode: 'repository',
      goproxyUpstream: 'https://proxy.example.test',
    })
    expect(depCacheScopeFor(perRepo.depCache, 'Visorian/Alpha')).toBe('repo:visorian/alpha')
    expect(depCacheScopeFor(perRepo.depCache, 'Visorian/Beta')).toBe('repo:visorian/beta')
    expect(effectiveGoProxyDepCache(perRepo.depCache, 'Visorian/Alpha')).toStrictEqual({
      scope: 'repo:visorian/alpha',
      upstream: 'https://proxy.example.test',
    })

    vi.stubEnv('BOMSCAN_GOPROXY_CACHE', 'owner')
    vi.stubEnv('BOMSCAN_GOPROXY_UPSTREAM', '')
    const perOwner = engineFromEnvironment('/repo', '/data')
    expect(depCacheScopeFor(perOwner.depCache, 'Visorian/Alpha')).toBe('owner:visorian')
    expect(depCacheScopeFor(perOwner.depCache, 'Other/Alpha')).toBe('owner:other')
    expect(effectiveGoProxyDepCache(perOwner.depCache, 'Visorian/Alpha')).toStrictEqual({
      scope: 'owner:visorian',
      upstream: DEFAULT_GOPROXY_UPSTREAM,
    })

    vi.stubEnv('BOMSCAN_GOPROXY_CACHE', 'global')
    expect(() => engineFromEnvironment('/repo', '/data')).toThrow('BOMSCAN_GOPROXY_CACHE')

    // Invalid upstream values must never echo embedded passwords, tokens, or raw URLs.
    for (const [badUpstream, secret] of [
      ['https://user:s3cr3t-pass@proxy.example.test', 's3cr3t-pass'],
      ['https://proxy.example.test?token=s3cr3t-token', 's3cr3t-token'],
      ['not-a-url-s3cr3t-raw', 's3cr3t-raw'],
      ['ftp://proxy.example.test/s3cr3t-ftp', 's3cr3t-ftp'],
    ] as const) {
      vi.stubEnv('BOMSCAN_GOPROXY_CACHE', 'repository')
      vi.stubEnv('BOMSCAN_GOPROXY_UPSTREAM', badUpstream)
      let caught: unknown = null
      try {
        engineFromEnvironment('/repo', '/data')
      } catch (error) {
        caught = error
      }
      expect(caught).toBeInstanceOf(Error)
      const text = caught instanceof Error ? caught.message : ''
      expect(text).toContain('BOMSCAN_GOPROXY_UPSTREAM')
      expect(text).not.toContain(secret)
      expect(text).not.toContain(badUpstream)
    }
  })
})

/** What engine-vm's `runtime` prints for a guest build. */
const RUNNER_ANSWER = {
  distro: { image: 'debian-13.7-d52108f96c62d403', sha256: 'd'.repeat(64) },
  engine: { sha256: 'e'.repeat(64), version: '0.1.0' },
  kernel: { sha256: 'k'.repeat(64) },
  platform: 'linux/arm64',
  runtime: 'unkernel',
  sdk: { version: '0.2.0-261128-df6d726' },
  syft: { sha256: 'f'.repeat(64), version: '1.55.0' },
}

/**
 * A runner that answers `runtime` with `answer`, or fails naming `failure`, and builds nothing. It
 * adds a line to `<path>.calls` for each `runtime` it answers.
 */
async function writeRunner(path: string, answer: string | null, failure = ''): Promise<void> {
  const respond =
    answer === null ? `echo '${failure}' >&2; exit 1` : `printf '%s\\n' '${answer}'; exit 0`
  await writeFile(
    path,
    `#!/bin/sh\nif [ "$1" = runtime ]; then echo runtime >> "$0.calls"; ${respond}; fi\n: > "$0.built"; exit 1\n`,
    'utf8',
  )
  await chmod(path, 0o755)
}

/** How often a runner from `writeRunner` answered `runtime`. */
async function runtimeCalls(runner: string): Promise<number> {
  const text = await readFile(`${runner}.calls`, 'utf8').catch(() => '')
  return text.split('\n').filter((line) => line !== '').length
}

/** A PATH holding only the named commands, each doing nothing. */
async function pathWith(dir: string, commands: readonly string[]): Promise<string> {
  const bin = join(dir, 'bin')
  await mkdir(bin)
  await Promise.all(
    commands.map(async (name) => {
      await writeRunner(join(bin, name), '{}')
    }),
  )
  return bin
}

describe('the unkernel runtime', () => {
  it('runs the local engine in the browser guest and records the actual engine and VM identities', async () => {
    const { dir, fakeEngine } = await makeCheckoutFixture()
    const guest = {
      distro: RUNNER_ANSWER.distro,
      kernel: { sha256: 'b'.repeat(64) },
      name: 'unkernel',
      sdk: RUNNER_ANSWER.sdk,
    }
    vi.stubEnv('BOMSCAN_BROWSER_BUILD', '1')
    vi.stubEnv('BOMSCAN_BROWSER_GUEST', JSON.stringify(guest))
    vi.stubEnv('BOMSCAN_ENGINE_RUNTIME', 'auto')
    vi.stubEnv('BOMSCAN_ENGINE_VM_PATH', join(dir, 'missing-runner'))
    vi.stubEnv('BOMSCAN_ENGINE_PATH', fakeEngine)
    vi.stubEnv('BOMSCAN_SYFT_PATH', '')
    const engine = engineFromEnvironment(dir, dir)
    expect(computedExecutable(engine)).toBe(fakeEngine)
    expect(computedPlatform(engine)).toBe('linux/arm64')
    await expect(toolIdentities(engine)).resolves.toStrictEqual({
      engine: { sha256: await sha256(fakeEngine), version: '0.1.0' },
      runtime: guest,
    })

    vi.stubEnv('PATH', '')
    const choice = await runtimeChoice(engine)
    expect(choice).toMatchObject({ picked: 'configured', runtime: 'unkernel' })
    const missing = choice.missing.flatMap((group) => group.missing).join(' ')
    const expected =
      platform() === 'linux' && arch() === 'arm64'
        ? ['Git on PATH', 'flock on PATH', 'newuidmap on PATH', 'newgidmap on PATH']
        : ['Linux on arm64']
    for (const problem of expected) {
      expect(missing).toContain(problem)
    }
    expect(missing).not.toContain('Node')
    expect(missing).not.toContain('runner')
  })

  it('rejects a browser guest with missing or invalid runtime provenance', () => {
    vi.stubEnv('BOMSCAN_BROWSER_BUILD', '1')
    for (const guest of [undefined, '{', JSON.stringify({ ...RUNNER_ANSWER, name: 'native' })]) {
      vi.stubEnv('BOMSCAN_BROWSER_GUEST', guest)
      expect(() => engineFromEnvironment('/repo', '/data')).toThrow('BOMSCAN_BROWSER_GUEST')
    }
  })

  it('runs computed builds through engine-vm only when selected, keeping the native engine for imports', () => {
    vi.stubEnv('BOMSCAN_ENGINE_RUNTIME', 'native')
    expect(engineFromEnvironment('/repo', '/data')).not.toHaveProperty('runtime')

    vi.stubEnv('BOMSCAN_ENGINE_RUNTIME', 'unkernel')
    vi.stubEnv('BOMSCAN_ENGINE_VM_PATH', '')
    vi.stubEnv('BOMSCAN_ENGINE_PATH', '/opt/bomscan-engine')
    expect(engineFromEnvironment('/repo', '/data')).toMatchObject({
      executable: '/opt/bomscan-engine',
      runner: '/repo/engine-vm/src/main.ts',
      runtime: 'unkernel',
    })
    vi.stubEnv('BOMSCAN_ENGINE_VM_PATH', '/opt/engine-vm')
    expect(engineFromEnvironment('/repo', '/data').runner).toBe('/opt/engine-vm')

    vi.stubEnv('BOMSCAN_ENGINE_RUNTIME', 'qemu')
    expect(() => engineFromEnvironment('/repo', '/data')).toThrow(
      'BOMSCAN_ENGINE_RUNTIME must be "auto", "native" or "unkernel", got "qemu".',
    )
  })

  it('checks the runner, Node, Git and flock instead of the host kernel, namespaces and Syft', async () => {
    const dir = await makeTempDir()
    const runner = join(dir, 'engine-vm')
    await writeRunner(runner, JSON.stringify(RUNNER_ANSWER))
    const engine: ComputedEngine = {
      ...makeEngine(dir, join(dir, 'missing-engine'), join(dir, 'missing-syft'), syftPinPath),
      runner,
      runtime: 'unkernel',
    }
    vi.stubEnv('PATH', await pathWith(dir, ['node', 'git', 'flock']))
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([])
    await expect(toolIdentities(engine)).resolves.toStrictEqual({
      engine: RUNNER_ANSWER.engine,
      runtime: {
        distro: RUNNER_ANSWER.distro,
        kernel: RUNNER_ANSWER.kernel,
        name: 'unkernel',
        sdk: RUNNER_ANSWER.sdk,
      },
      syft: RUNNER_ANSWER.syft,
    })
    await expect(toolIdentities({ ...engine, syft: '' })).resolves.not.toHaveProperty('syft')

    await writeRunner(runner, JSON.stringify({ ...RUNNER_ANSWER, syft: undefined }))
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([])
    await expect(toolIdentities(engine)).resolves.not.toHaveProperty('syft')

    await writeRunner(runner, null, 'The installed unkernel SDK is 0.1.0; the runner pins 0.2.0.')
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([
      'a working unkernel runner (The installed unkernel SDK is 0.1.0; the runner pins 0.2.0.)',
    ])

    vi.stubEnv('PATH', join(dir, 'nothing'))
    await expect(
      missingPrerequisites({ ...engine, runner: join(dir, 'missing-runner') }),
    ).resolves.toStrictEqual([
      `the unkernel runner at ${join(dir, 'missing-runner')} (run bun install in engine-vm)`,
      'Node 24 or newer with JSPI on PATH',
      'Git on PATH',
      'flock on PATH',
    ])
  })
})

describe('the auto runtime', () => {
  it('is the default, for an unset, empty or explicit auto', () => {
    vi.stubEnv('BOMSCAN_ENGINE_VM_PATH', '')
    for (const value of [undefined, '', ' Auto ']) {
      vi.stubEnv('BOMSCAN_ENGINE_RUNTIME', value)
      expect(engineFromEnvironment('/repo', '/data')).toMatchObject({
        runner: '/repo/engine-vm/src/main.ts',
        runtime: 'auto',
      })
    }
  })

  it('picks native when this host passes the native check, without asking the runner', async () => {
    const { dir, fakeEngine, installedSyft, pinFile } = await makeCheckoutFixture()
    await writeScript(installedSyft, 'exit 0')
    await writeMatchingProvenance(installedSyft, pinFile, await sha256(installedSyft))
    const runner = join(dir, 'engine-vm')
    await writeRunner(runner, JSON.stringify(RUNNER_ANSWER))
    vi.stubEnv('PATH', await pathWith(dir, ['newuidmap', 'newgidmap', 'git', 'flock', 'node']))
    const engine = makeEngine(dir, fakeEngine, installedSyft, pinFile)
    // Kernel, namespaces and subordinate IDs come from the host, so what it lacks decides.
    const native = await missingPrerequisites(engine)
    const usable = native.length === 0

    await expect(runtimeChoice({ ...engine, runner, runtime: 'auto' })).resolves.toStrictEqual({
      missing: [],
      nativeMissing: native,
      picked: 'auto',
      runtime: usable ? 'native' : 'unkernel',
    })
    await expect(runtimeCalls(runner)).resolves.toBe(usable ? 0 : 1)
  })

  it('falls back to unkernel, naming what the native check lacks, and keeps that choice', async () => {
    const dir = await makeTempDir()
    const runner = join(dir, 'engine-vm')
    await writeRunner(runner, JSON.stringify(RUNNER_ANSWER))
    vi.stubEnv('PATH', await pathWith(dir, ['node', 'git', 'flock']))
    const native = makeEngine(
      dir,
      join(dir, 'missing-engine'),
      join(dir, 'missing-syft'),
      syftPinPath,
    )
    const nativeMissing = await missingPrerequisites(native)
    expect(nativeMissing.length).toBeGreaterThan(0)
    const engine: ComputedEngine = { ...native, runner, runtime: 'auto' }

    const choice = await runtimeChoice(engine)
    expect(choice).toStrictEqual({
      missing: [],
      nativeMissing,
      picked: 'auto',
      runtime: 'unkernel',
    })
    // Later reads, also through a copy that carries a refresh's signal, answer from that choice.
    await writeRunner(runner, null, 'The runner broke after the server started.')
    await expect(runtimeChoice({ ...engine, signal: new AbortController().signal })).resolves.toBe(
      choice,
    )
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([])
    await expect(runtimeCalls(runner)).resolves.toBe(1)
  })

  it('falls back to unkernel when the native check fails outright, and keeps no rejection', async () => {
    const dir = await makeTempDir()
    const runner = join(dir, 'engine-vm')
    await writeRunner(runner, JSON.stringify(RUNNER_ANSWER))
    const syft = join(dir, 'syft')
    await writeScript(syft, 'exit 0')
    vi.stubEnv('PATH', await pathWith(dir, ['node', 'git', 'flock']))
    // An executable Syft beside a pin file that is gone makes the native Syft check throw.
    const engine: ComputedEngine = {
      ...makeEngine(dir, join(dir, 'missing-engine'), syft, join(dir, 'missing', 'syft.json')),
      runner,
      runtime: 'auto',
    }
    const choice = await runtimeChoice(engine)
    expect(choice).toMatchObject({ missing: [], picked: 'auto', runtime: 'unkernel' })
    expect(choice.nativeMissing.length).toBeGreaterThan(0)
    // On a host that gets past the platform check, the unreadable pin hides nothing else it lacks.
    const amd64 = platform() === 'linux' && arch() === 'x64'
    expect(
      choice.nativeMissing.includes(
        `the engine at ${engine.executable} (run bun run build:engine)`,
      ),
    ).toBe(amd64)
    expect(
      choice.nativeMissing.some((problem) => problem.startsWith('a readable Syft and pin at')),
    ).toBe(amd64)
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([])
  })

  it("builds with the picked runtime: the runner's identities when it fell back to unkernel", async () => {
    const dir = await makeTempDir()
    const runner = join(dir, 'engine-vm')
    await writeRunner(runner, JSON.stringify(RUNNER_ANSWER))
    vi.stubEnv('PATH', await pathWith(dir, ['node', 'git', 'flock']))
    const engine: ComputedEngine = {
      ...makeEngine(dir, join(dir, 'missing-engine'), join(dir, 'missing-syft'), syftPinPath),
      runner,
      runtime: 'auto',
    }
    await expect(toolIdentities(engine)).resolves.toMatchObject({
      engine: RUNNER_ANSWER.engine,
      runtime: { name: 'unkernel' },
    })
  })

  it('names what each runtime lacks, labelled, when neither is usable', async () => {
    const dir = await makeTempDir()
    const runner = join(dir, 'missing-runner')
    vi.stubEnv('PATH', join(dir, 'nothing'))
    const native = makeEngine(
      dir,
      join(dir, 'missing-engine'),
      join(dir, 'missing-syft'),
      syftPinPath,
    )
    const nativeMissing = await missingPrerequisites(native)
    const unkernelMissing = await missingPrerequisites({ ...native, runner, runtime: 'unkernel' })
    const engine: ComputedEngine = { ...native, runner, runtime: 'auto' }

    await expect(runtimeChoice(engine)).resolves.toStrictEqual({
      missing: [
        { missing: nativeMissing, runtime: 'native' },
        { missing: unkernelMissing, runtime: 'unkernel' },
      ],
      nativeMissing: [],
      picked: 'auto',
      runtime: null,
    })
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([
      ...nativeMissing.map((problem) => `native: ${problem}`),
      ...unkernelMissing.map((problem) => `unkernel: ${problem}`),
    ])
    await expect(toolIdentities(engine)).rejects.toThrow('no engine runtime it can build with')
  })

  it('checks a configured runtime again on every read', async () => {
    const dir = await makeTempDir()
    const runner = join(dir, 'engine-vm')
    await writeRunner(runner, JSON.stringify(RUNNER_ANSWER))
    vi.stubEnv('PATH', await pathWith(dir, ['node', 'git', 'flock']))
    const engine: ComputedEngine = {
      ...makeEngine(dir, join(dir, 'missing-engine'), join(dir, 'missing-syft'), syftPinPath),
      runner,
      runtime: 'unkernel',
    }
    await expect(runtimeChoice(engine)).resolves.toStrictEqual({
      missing: [],
      nativeMissing: [],
      picked: 'configured',
      runtime: 'unkernel',
    })
    await writeRunner(runner, null, 'The runner broke.')
    await expect(runtimeChoice(engine)).resolves.toStrictEqual({
      missing: [
        { missing: ['a working unkernel runner (The runner broke.)'], runtime: 'unkernel' },
      ],
      nativeMissing: [],
      picked: 'configured',
      runtime: 'unkernel',
    })
    await expect(runtimeCalls(runner)).resolves.toBe(2)
  })
})
