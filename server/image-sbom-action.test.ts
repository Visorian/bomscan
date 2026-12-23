import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import { parseArtifact, SBOMS } from './image-artifacts.ts'

const TEST_TIMEOUT = 60_000
const root = fileURLToPath(new URL('..', import.meta.url))
const actionDir = join(root, 'actions/image-sbom')
const BUILD_SHA = 'c6f96b1b9d3ea9912a2db7468331a8313e48353e'
// Not a release, so the tests cannot depend on the version the action pins.
const ENGINE_ARCHIVE = 'bomscan-engine_99.0.0_linux_amd64.tar.gz'
const DIGEST_A = `sha256:${'a'.repeat(64)}`
const DIGEST_B = `sha256:${'b'.repeat(64)}`
const DIGEST_C = `sha256:${'c'.repeat(64)}`
const PUBLIC_KEYS = [
  '-----BEGIN PUBLIC KEY-----',
  'KEYONE',
  '-----END PUBLIC KEY-----',
  '-----BEGIN PUBLIC KEY-----',
  'KEYTWO',
  '-----END PUBLIC KEY-----',
].join('\n')

const DOLLAR = '$'

function sh(expression: string): string {
  return `${DOLLAR}{${expression}}`
}

const tempDirs: string[] = []
const closeServers: (() => Promise<void>)[] = []

afterEach(async () => {
  await Promise.all(
    closeServers.splice(0).map(async (close) => {
      await close()
    }),
  )
  await Promise.all(
    tempDirs.splice(0).map(async (dir) => {
      await rm(dir, { force: true, maxRetries: 3, recursive: true })
    }),
  )
}, TEST_TIMEOUT)

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'bomscan-image-sbom-action-'))
  tempDirs.push(dir)
  return dir
}

function sha256Bytes(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex')
}

async function runCmd(
  command: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }> {
  return await new Promise((resolve) => {
    execFile(command, args, { env, timeout: 30_000 }, (error, stdout, stderr) => {
      if (error === null) {
        resolve({ code: 0, stderr, stdout })
        return
      }
      const code = typeof error.code === 'number' ? error.code : 1
      resolve({ code, stderr, stdout })
    })
  })
}

interface ActionHarness {
  readonly scriptPath: string
  readonly toolCache: string
  readonly engineDownloads: () => number
  readonly engineApiDownloads: () => number
  readonly syftDownloads: () => number
  readonly cosignDownloads: () => number
  readonly thirdPartyAuthHeaders: () => readonly string[]
  readonly engineArgsLog: string
  readonly runAction: (
    images: readonly Record<string, string>[],
    options?: {
      readonly concurrency?: number | string
      readonly engineToken?: string
      readonly ignoreTlog?: boolean
      readonly normalize?: string
      readonly publicKeys?: string
      readonly syftFallback?: string
      readonly upload?: string
    },
  ) => Promise<{
    readonly code: number
    readonly stdout: string
    readonly stderr: string
    readonly outputPath: string
    readonly githubOutput: string
    readonly workDir: string
  }>
}

/**
 * Engines up to v0.8.0 only print text. Later ones write each failure as a JSON object, and this
 * one words its messages differently, so the action cannot depend on them.
 */
type EngineKind = 'text' | 'codes'

/** Bash that defines `refuse <code> <old message> <message> <details>`. */
function refusal(kind: EngineKind): string[] {
  return kind === 'text'
    ? [
        'if [[ "$1" == --* ]]; then echo "unknown command $1" >&2; exit 2; fi',
        'refuse() { echo "$2" >&2; exit 1; }',
      ]
    : [
        'json=false',
        'if [[ "$1" == --json-errors ]]; then json=true; shift; fi',
        'refuse() {',
        '  [[ "$json" == true ]] || { echo "called without --json-errors" >&2; exit 97; }',
        '  echo "progress on stderr" >&2',
        String.raw`  printf '{"code":"%s","message":"%s","details":%s}\n' "$1" "$3" "$4" >&2`,
        '  exit 1',
        '}',
      ]
}

function buildFakeEngineScript(argsLog: string, kind: EngineKind): string {
  return [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    ...refusal(kind),
    `if [[ "${sh('1:-')}" == "version" ]]; then`,
    '  echo "99.0.0"',
    '  exit 0',
    'fi',
    `if [[ -n "${sh('ENGINE_TOKEN:-')}" ]]; then`,
    '  echo "ENGINE_TOKEN leaked to bomscan-engine" >&2',
    '  exit 98',
    'fi',
    String.raw`printf '%s\n' "$*" >> ${JSON.stringify(argsLog)}`,
    'cataloger="auto"',
    'platform=""',
    'syft_bin=""',
    'out_dir=""',
    'ref=""',
    'shift',
    'while (( $# > 0 )); do',
    '  case "$1" in',
    '    --cataloger) cataloger="$2"; shift 2 ;;',
    '    --platform) platform="$2"; shift 2 ;;',
    '    --syft) syft_bin="$2"; shift 2 ;;',
    '    --output) out_dir="$2"; shift 2 ;;',
    '    --image) ref="$2"; shift 2 ;;',
    '    --cache) shift 2 ;;',
    '    --no-export-image) shift ;;',
    '    *) shift ;;',
    '  esac',
    'done',
    'if [[ "$ref" == *"arm64-only"* && "$platform" != "linux/arm64" ]]; then',
    `  refuse platform-mismatch "image platform linux/arm64/ does not match $platform" "other machine" '{"platform":{"os":"linux","architecture":"arm64"}}'`,
    'fi',
    'if [[ "$ref" == *"windows"* ]]; then',
    `  refuse platform-mismatch "image platform windows/amd64/ does not match $platform" "other system" '{"platform":{"os":"windows","architecture":"amd64"}}'`,
    'fi',
    'if [[ "$ref" == *"fail-image"* ]]; then',
    '  if [[ "$ref" == *"fail-image-1"* ]]; then sleep 0.15; fi',
    '  echo "diag-start:$ref" >&2',
    '  echo "diag-end:$ref" >&2',
    '  exit 42',
    'fi',
    'if [[ "$cataloger" == "auto" && "$ref" == *"unsupported"* ]]; then',
    '  if [[ -n "$syft_bin" && -x "$syft_bin" ]]; then',
    '    cataloger="syft"',
    '  else',
    `    refuse unsupported-ecosystem "image contains ecosystems unsupported by native cataloger (java-archive); pass --syft or install syft" "no support for java-archive" '{"gaps":[{"code":"unsupported-ecosystem","ecosystem":"java-archive"}]}'`,
    '  fi',
    'fi',
    'if [[ "$ref" == *"slow-gen"* ]]; then',
    '  sleep 0.3',
    'fi',
    'mkdir -p "$out_dir"',
    String.raw`printf '{"schemaVersion":"bomscan.receipt/v1","platform":{"architecture":"%s","os":"linux"}${kind === 'codes' ? ',"coverage":{"complete":true}' : ''}}\n' "${sh('platform#linux/')}" > "$out_dir/receipt.json"`,
    `out="${sh('out_dir')}/sbom.cdx.json"`,
    `pkg_name="${sh('ref%%@*')}"`,
    `pkg_name="${sh('pkg_name##*/')}"`,
    'if [[ "$cataloger" == "syft" ]]; then',
    '  [[ -x "$syft_bin" ]] || { echo "missing syft binary: $syft_bin" >&2; exit 2; }',
    '  "$syft_bin" scan "oci-dir:$out_dir" --output "cyclonedx-json=$out" --pkg "$pkg_name"',
    'elif [[ "$pkg_name" == "norm-test" ]]; then',
    String.raw`  printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"libssl3","version":"3.0.15-1~deb12u1","purl":"pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&upstream=openssl%%403.0.15-1~deb12u1&distro=debian-12.7"},{"type":"library","name":"stdlib","version":"go1.26.0","purl":"pkg:golang/stdlib@go1.26.0"}]}\n' > "$out"`,
    'else',
    String.raw`  printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"%s","version":"1.0.0","purl":"pkg:generic/%s@1.0.0"}]}\n' "$pkg_name" "$pkg_name" > "$out"`,
    'fi',
    '',
  ].join('\n')
}

function buildFakeSyftScript(): string {
  return [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    `if [[ -n "${sh('ENGINE_TOKEN:-')}" ]]; then`,
    '  echo "ENGINE_TOKEN leaked to syft" >&2',
    '  exit 98',
    'fi',
    `if [[ "${sh('1:-')}" == "version" ]]; then`,
    `  echo '{"version":"1.57.2"}'`,
    '  exit 0',
    'fi',
    'out=""',
    'pkg_name="syft-pkg"',
    'while (( $# > 0 )); do',
    '  case "$1" in',
    `    --output) out="${sh('2#cyclonedx-json=')}"; shift 2 ;;`,
    '    --pkg) pkg_name="$2"; shift 2 ;;',
    '    *) shift ;;',
    '  esac',
    'done',
    String.raw`printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"syft-%s","version":"1.0.0","purl":"pkg:generic/syft-%s@1.0.0"}]}\n' "$pkg_name" "$pkg_name" > "$out"`,
    '',
  ].join('\n')
}

function buildFakeCosignScript(): string {
  return [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    `if [[ "${sh('1:-')}" == "version" ]]; then`,
    `  echo '{"gitVersion":"v3.1.6"}'`,
    '  exit 0',
    'fi',
    `if [[ -n "${sh('ENGINE_TOKEN:-')}" ]]; then`,
    '  echo "ENGINE_TOKEN leaked to cosign" >&2',
    '  exit 98',
    'fi',
    'key_file=""',
    'ref=""',
    // Like cosign, take a flag's default from the environment.
    `ignore_tlog="${sh('COSIGN_INSECURE_IGNORE_TLOG:-false')}"`,
    'while (( $# > 0 )); do',
    '  case "$1" in',
    '    --key) key_file="$2"; shift 2 ;;',
    '    --type) shift 2 ;;',
    `    --insecure-ignore-tlog=*) ignore_tlog="${sh('1#*=')}"; shift ;;`,
    '    verify-attestation|--check-claims=true|--private-infrastructure=false) shift ;;',
    '    *) ref="$1"; shift ;;',
    '  esac',
    'done',
    'if [[ "$ref" == *"no-tlog"* && "$ignore_tlog" != true ]]; then',
    '  echo "not enough verified log entries from transparency log" >&2',
    '  exit 1',
    'fi',
    'key_body="$(cat "$key_file")"',
    'if [[ "$ref" == *"att-one"* ]]; then',
    '  sleep 0.2',
    '  if [[ "$key_body" != *"KEYONE"* ]]; then echo "wrong key for att-one" >&2; exit 1; fi',
    '  comp="attested-pkg-one"',
    'elif [[ "$ref" == *"att-two"* ]]; then',
    '  sleep 0.05',
    '  if [[ "$key_body" != *"KEYTWO"* ]]; then echo "wrong key for att-two" >&2; exit 1; fi',
    '  comp="attested-pkg-two"',
    'else',
    '  echo "unverified attestation for $ref" >&2',
    '  exit 1',
    'fi',
    `payload="$(printf '{"predicateType":"https://cyclonedx.org/bom","predicate":{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"%s","version":"2.0.0","purl":"pkg:generic/%s@2.0.0"}]}}' "$comp" "$comp" | base64 -w 0)"`,
    String.raw`printf '{"payload":"%s"}\n' "$payload"`,
    '',
  ].join('\n')
}

async function createActionHarness(kind: EngineKind = 'codes'): Promise<ActionHarness> {
  const dir = await makeTempDir()
  const toolSrc = join(dir, 'tool-src')
  const toolCache = join(dir, 'tool-cache')
  const engineArgsLog = join(dir, 'engine-args.log')
  await mkdir(toolSrc)
  await mkdir(toolCache)

  const engineBin = join(toolSrc, 'bomscan-engine')
  await writeFile(engineBin, buildFakeEngineScript(engineArgsLog, kind), 'utf8')
  await chmod(engineBin, 0o755)
  const engineArchivePath = join(dir, 'bomscan-engine.tar.gz')
  const engineTar = await runCmd('tar', [
    '-czf',
    engineArchivePath,
    '-C',
    toolSrc,
    'bomscan-engine',
  ])
  if (engineTar.code !== 0) {
    throw new Error(`engine tar failed: ${engineTar.stderr}`)
  }
  const engineArchive = await readFile(engineArchivePath)
  const engineDigest = sha256Bytes(engineArchive)

  const syftBin = join(toolSrc, 'syft')
  await writeFile(syftBin, buildFakeSyftScript(), 'utf8')
  await chmod(syftBin, 0o755)
  const syftArchivePath = join(dir, 'syft.tar.gz')
  const tarResult = await runCmd('tar', ['-czf', syftArchivePath, '-C', toolSrc, 'syft'])
  if (tarResult.code !== 0) {
    throw new Error(`tar failed: ${tarResult.stderr}`)
  }
  const syftArchive = await readFile(syftArchivePath)
  const syftDigest = sha256Bytes(syftArchive)

  const cosignBin = Buffer.from(buildFakeCosignScript(), 'utf8')
  const cosignDigest = sha256Bytes(cosignBin)

  let engineHits = 0
  let engineApiHits = 0
  let syftHits = 0
  let cosignHits = 0
  const thirdPartyAuth: string[] = []
  const server = createServer((req, res) => {
    if (req.url === '/api/tags/v99.0.0') {
      if (req.headers.authorization !== 'Bearer test-release-token') {
        res.writeHead(401)
        res.end('unauthorized')
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          assets: [{ id: 833238656, name: ENGINE_ARCHIVE }],
        }),
      )
      return
    }
    if (req.url === '/api/assets/833238656') {
      if (
        req.headers.authorization !== 'Bearer test-release-token' ||
        req.headers.accept !== 'application/octet-stream'
      ) {
        res.writeHead(401)
        res.end('unauthorized')
        return
      }
      engineHits += 1
      engineApiHits += 1
      res.writeHead(200, { 'content-type': 'application/octet-stream' })
      res.end(engineArchive)
      return
    }
    if (req.url === '/bomscan-engine.tar.gz') {
      engineHits += 1
      res.writeHead(200, { 'content-type': 'application/gzip' })
      res.end(engineArchive)
      return
    }
    if (req.url === '/syft.tar.gz') {
      if (req.headers.authorization !== undefined) {
        thirdPartyAuth.push(`syft:${req.headers.authorization}`)
      }
      syftHits += 1
      res.writeHead(200, { 'content-type': 'application/gzip' })
      res.end(syftArchive)
      return
    }
    if (req.url === '/cosign') {
      if (req.headers.authorization !== undefined) {
        thirdPartyAuth.push(`cosign:${req.headers.authorization}`)
      }
      cosignHits += 1
      res.writeHead(200, { 'content-type': 'application/octet-stream' })
      res.end(cosignBin)
      return
    }
    res.writeHead(404)
    res.end('not found')
  })
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve()
    })
  })
  closeServers.push(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err === undefined) {
          resolve()
        } else {
          reject(err)
        }
      })
    })
  })
  const address = server.address()
  if (address === null || typeof address === 'string') {
    throw new Error('Expected TCP address for fake tool server')
  }
  const baseUrl = `http://127.0.0.1:${String(address.port)}`

  // GitHub downloads an action with the whole repository around it.
  const harnessDir = join(dir, 'repository/actions/image-sbom')
  await mkdir(harnessDir, { recursive: true })
  await writeFile(join(dir, 'repository/version.txt'), '1.2.3\n', 'utf8')
  await copyFile(join(actionDir, 'osv-sbom.jq'), join(harnessDir, 'osv-sbom.jq'))
  await writeFile(join(harnessDir, 'engine.sha256'), `${engineDigest}  ${ENGINE_ARCHIVE}\n`, 'utf8')
  const original = await readFile(join(actionDir, 'image-sbom.sh'), 'utf8')
  const engineUrl = `https://github.com/Visorian/bomscan/releases/download/v${sh('engine_version')}/${sh('engine_asset')}`
  const engineApiUrl = 'https://api.github.com/repos/Visorian/bomscan/releases'
  const syftUrl = `https://github.com/anchore/syft/releases/download/v${sh('syft_version')}/syft_${sh('syft_version')}_linux_${sh('arch')}.tar.gz`
  const cosignUrl = `https://github.com/sigstore/cosign/releases/download/v${sh('cosign_version')}/cosign-linux-${sh('arch')}`
  const patched = original
    .replace('ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b', syftDigest)
    .replace('318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6', cosignDigest)
    .replace(engineUrl, `${baseUrl}/bomscan-engine.tar.gz`)
    .replace(engineApiUrl, `${baseUrl}/api`)
    .replace(syftUrl, `${baseUrl}/syft.tar.gz`)
    .replace(cosignUrl, `${baseUrl}/cosign`)
  const scriptPath = join(harnessDir, 'image-sbom.sh')
  await writeFile(scriptPath, patched, 'utf8')
  await chmod(scriptPath, 0o755)

  return {
    cosignDownloads: () => cosignHits,
    engineApiDownloads: () => engineApiHits,
    engineArgsLog,
    engineDownloads: () => engineHits,
    runAction: async (images, options) => {
      const runDir = await mkdtemp(join(dir, 'run-'))
      const runnerTemp = join(runDir, 'runner-temp')
      const githubOutputFile = join(runDir, 'github-output')
      await mkdir(runnerTemp)
      await writeFile(githubOutputFile, '', 'utf8')
      const result = await runCmd('bash', [scriptPath], {
        ...process.env,
        BOMSCAN_IMAGE_SBOM_CONCURRENCY: String(options?.concurrency ?? 4),
        BUILD_SHA,
        ...(options?.engineToken === undefined ? {} : { ENGINE_TOKEN: options.engineToken }),
        GITHUB_OUTPUT: githubOutputFile,
        IMAGES: JSON.stringify(images),
        INSECURE_IGNORE_TLOG: String(options?.ignoreTlog ?? false),
        ...(options?.normalize === undefined ? {} : { NORMALIZE: options.normalize }),
        PUBLIC_KEYS: options?.publicKeys ?? PUBLIC_KEYS,
        RUN_ID: '42',
        RUN_URL: 'https://github.com/Visorian/bomscan/actions/runs/42',
        RUNNER_ARCH: 'X64',
        RUNNER_OS: 'Linux',
        RUNNER_TEMP: runnerTemp,
        RUNNER_TOOL_CACHE: toolCache,
        SYFT_FALLBACK: options?.syftFallback,
        ...(options?.upload === undefined ? {} : { UPLOAD: options.upload }),
      })
      return {
        ...result,
        githubOutput: await readFile(githubOutputFile, 'utf8'),
        outputPath: join(runnerTemp, 'bomscan-sboms/bomscan-sboms.json'),
        workDir: join(runnerTemp, 'bomscan-image-sbom'),
      }
    },
    scriptPath,
    syftDownloads: () => syftHits,
    thirdPartyAuthHeaders: () => thirdPartyAuth,
    toolCache,
  }
}

/** The generator, platform, verification and coverage of each image. */
function metadata(manifest: unknown): unknown[] {
  return array(fields(manifest).get('images')).map((entry) => {
    const image = fields(entry)
    return {
      coverage: image.get('coverage'),
      generator: image.get('generator'),
      platform: image.get('platform'),
      verification: image.get('verification'),
    }
  })
}

const generator = { name: 'bomscan-image-sbom', version: '1.2.3' }
const unchecked = { signature: 'not-checked', transparencyLog: 'not-checked' }
const kinds = [
  ['text', undefined],
  ['codes', { complete: true }],
] as const

describe('image-sbom action script', { timeout: TEST_TIMEOUT }, () => {
  it('uses bomscan-engine natively without downloading syft, preserves order, isolates attestations, and repairs verified tool cache', async () => {
    const harness = await createActionHarness()
    const images = [
      {
        reference: `registry.example/slow-gen@${DIGEST_A}`,
        sbom: 'generated',
        service: 'svc-first',
      },
      {
        reference: `registry.example/att-one@${DIGEST_B}`,
        sbom: 'attested',
        service: 'svc-second',
      },
      { reference: `registry.example/att-two@${DIGEST_C}`, sbom: 'attested', service: 'svc-third' },
    ]

    const first = await harness.runAction(images, {
      concurrency: 3,
      engineToken: 'test-release-token',
    })
    expect(first.code).toBe(0)
    expect(harness.engineDownloads()).toBe(1)
    expect(harness.engineApiDownloads()).toBe(1)
    expect(harness.syftDownloads()).toBe(0)
    expect(harness.cosignDownloads()).toBe(1)
    expect(harness.thirdPartyAuthHeaders()).toStrictEqual([])

    const engineArgs = await readFile(harness.engineArgsLog, 'utf8')
    expect(engineArgs).toContain('fetch --no-export-image --cataloger auto --syft ')
    expect(engineArgs).toContain('/no-syft ')
    expect(engineArgs).toContain('--platform linux/amd64')

    const manifest = fields(parse(await readFile(first.outputPath, 'utf8')))
    expect(string(manifest.get('schema'))).toBe('bomscan.sboms/v1')
    const entries = array(manifest.get('images')).map((entry) => fields(entry))
    expect(entries.map((entry) => string(entry.get('service')))).toStrictEqual([
      'svc-first',
      'svc-second',
      'svc-third',
    ])
    expect(entries.map((entry) => string(entry.get('source')))).toStrictEqual([
      'engine',
      'attestation',
      'attestation',
    ])
    const compNames = entries.map((entry) => {
      const sbom = fields(entry.get('sbom'))
      const firstComp = fields(array(sbom.get('components'))[0])
      return string(firstComp.get('name'))
    })
    expect(compNames).toStrictEqual(['slow-gen', 'attested-pkg-one', 'attested-pkg-two'])
    expect(manifest.get('generator')).toStrictEqual(generator)
    // cosign names no platform for an attested image, and the runner's is no evidence.
    const attested = {
      coverage: undefined,
      generator,
      platform: undefined,
      verification: { signature: 'verified', transparencyLog: 'verified' },
    }
    expect(metadata(Object.fromEntries(manifest))).toStrictEqual([
      {
        coverage: { complete: true },
        generator,
        platform: { architecture: 'amd64', os: 'linux' },
        verification: unchecked,
      },
      attested,
      attested,
    ])
    expect(first.githubOutput).toContain(`path=${first.outputPath}`)
    await expect(readFile(join(first.workDir, 'images.json'))).rejects.toThrow('ENOENT')

    // Warm tool cache hit: zero extra HTTP downloads.
    const second = await harness.runAction(images, { concurrency: 3 })
    expect(second.code).toBe(0)
    expect(harness.engineDownloads()).toBe(1)
    expect(harness.syftDownloads()).toBe(0)
    expect(harness.cosignDownloads()).toBe(1)

    // Corrupted cached engine and cosign artifacts are rejected by SHA-256 and atomically repaired.
    const cachedEngine = join(
      harness.toolCache,
      `bomscan-image-sbom/bomscan-engine/99.0.0/${ENGINE_ARCHIVE}`,
    )
    const cachedCosign = join(
      harness.toolCache,
      'bomscan-image-sbom/cosign/3.1.6/cosign-linux-amd64',
    )
    await writeFile(cachedEngine, 'corrupted-tarball', 'utf8')
    await writeFile(cachedCosign, '#!/usr/bin/env bash\necho pwned >&2\nexit 99\n', 'utf8')
    const third = await harness.runAction(images, { concurrency: 3 })
    expect(third.code).toBe(0)
    expect(harness.engineDownloads()).toBe(2)
    expect(harness.syftDownloads()).toBe(0)
    expect(harness.cosignDownloads()).toBe(2)

    // Repaired cache entries serve subsequent runs without downloading again.
    const fourth = await harness.runAction(images, { concurrency: 3 })
    expect(fourth.code).toBe(0)
    expect(harness.engineDownloads()).toBe(2)
    expect(harness.cosignDownloads()).toBe(2)
  })

  it('records an attestation outside the transparency log only when told to ignore the log', async () => {
    const harness = await createActionHarness()
    const images = [{ reference: `registry.example/att-one-no-tlog@${DIGEST_A}`, service: 'app' }]
    vi.stubEnv('COSIGN_INSECURE_IGNORE_TLOG', 'true')
    const refused = await harness.runAction(images)
    vi.unstubAllEnvs()
    expect(refused.code).not.toBe(0)
    expect(refused.stderr).toContain('transparency log')
    await expect(readFile(refused.outputPath)).rejects.toThrow('ENOENT')

    const ignored = await harness.runAction(images, { ignoreTlog: true })
    expect(ignored.code).toBe(0)
    expect(metadata(parse(await readFile(ignored.outputPath, 'utf8')))).toStrictEqual([
      {
        coverage: undefined,
        generator,
        platform: undefined,
        verification: { signature: 'verified', transparencyLog: 'not-checked' },
      },
    ])
  })

  it.each(kinds)(
    'rejects unsupported images without downloading Syft or publishing a partial bundle when fallback is off, with a %s engine',
    async (kind) => {
      const harness = await createActionHarness(kind)
      const result = await harness.runAction(
        [
          { reference: `registry.example/native@${DIGEST_A}`, service: 'native' },
          { reference: `registry.example/unsupported@${DIGEST_B}`, service: 'java' },
        ],
        { publicKeys: '', syftFallback: 'false' },
      )
      expect(harness.syftDownloads()).toBe(0)
      expect(result.code).not.toBe(0)
      expect(result.stderr).toContain('java-archive')
      expect(result.stderr).toContain('syft-fallback')
      expect(result.githubOutput).toBe('')
      await expect(readFile(result.outputPath)).rejects.toThrow('ENOENT')
    },
  )

  it.each(kinds)(
    'lazily installs syft once under concurrent fallback for images unsupported by the native cataloger, with a %s engine',
    async (kind, coverage) => {
      const harness = await createActionHarness(kind)
      const images = [
        {
          reference: `registry.example/unsupported-a@${DIGEST_A}`,
          sbom: 'generated',
          service: 'svc-java-a',
        },
        {
          reference: `registry.example/slow-gen@${DIGEST_B}`,
          sbom: 'generated',
          service: 'svc-native',
        },
        {
          reference: `registry.example/unsupported-b@${DIGEST_C}`,
          sbom: 'generated',
          service: 'svc-java-b',
        },
      ]

      const first = await harness.runAction(images, {
        concurrency: 3,
        engineToken: 'test-release-token',
        publicKeys: '',
      })
      expect(first.code).toBe(0)
      expect(harness.engineDownloads()).toBe(1)
      expect(harness.engineApiDownloads()).toBe(1)
      expect(harness.syftDownloads()).toBe(1)
      expect(harness.cosignDownloads()).toBe(0)
      expect(harness.thirdPartyAuthHeaders()).toStrictEqual([])

      const manifest = fields(parse(await readFile(first.outputPath, 'utf8')))
      const entries = array(manifest.get('images')).map((entry) => fields(entry))
      expect(entries.map((entry) => string(entry.get('service')))).toStrictEqual([
        'svc-java-a',
        'svc-native',
        'svc-java-b',
      ])
      expect(entries.map((entry) => string(entry.get('source')))).toStrictEqual([
        'syft',
        'engine',
        'syft',
      ])
      const compNames = entries.map((entry) => {
        const sbom = fields(entry.get('sbom'))
        const firstComp = fields(array(sbom.get('components'))[0])
        return string(firstComp.get('name'))
      })
      expect(compNames).toStrictEqual(['syft-unsupported-a', 'slow-gen', 'syft-unsupported-b'])
      const scanned = {
        coverage,
        generator,
        platform: { architecture: 'amd64', os: 'linux' },
        verification: unchecked,
      }
      expect(metadata(Object.fromEntries(manifest))).toStrictEqual([scanned, scanned, scanned])
      expect(first.stdout).toContain(
        kind === 'text'
          ? 'image contains ecosystems unsupported by native cataloger'
          : 'no support for java-archive',
      )

      // Subsequent fallback run reuses cached syft without another download.
      const second = await harness.runAction(images, { concurrency: 3, publicKeys: '' })
      expect(second.code).toBe(0)
      expect(harness.engineDownloads()).toBe(1)
      expect(harness.syftDownloads()).toBe(1)
    },
  )

  it.each(kinds)(
    'retries single-manifest images of another Linux architecture and reports actionable token errors on API 401, with a %s engine',
    async (kind) => {
      const harness = await createActionHarness(kind)
      const authFail = await harness.runAction(
        [
          {
            reference: `registry.example/arm64-only@${DIGEST_A}`,
            sbom: 'generated',
            service: 'arm',
          },
        ],
        { engineToken: 'wrong-token', publicKeys: '' },
      )
      expect(authFail.code).not.toBe(0)
      expect(authFail.stderr).toContain(
        "pass a 'token' input with contents:read on Visorian/bomscan",
      )

      const ok = await harness.runAction(
        [
          {
            reference: `registry.example/arm64-only@${DIGEST_A}`,
            sbom: 'generated',
            service: 'arm',
          },
        ],
        { engineToken: 'test-release-token', publicKeys: '', syftFallback: 'false' },
      )
      expect(ok.code).toBe(0)
      const engineArgs = await readFile(harness.engineArgsLog, 'utf8')
      expect(engineArgs).toContain('--platform linux/amd64')
      expect(engineArgs).toContain('--platform linux/arm64')
      const manifest = fields(parse(await readFile(ok.outputPath, 'utf8')))
      const [entry] = array(manifest.get('images')).map((item) => fields(item))
      expect(string(entry?.get('source'))).toBe('engine')
      expect(entry?.get('platform')).toStrictEqual({ architecture: 'arm64', os: 'linux' })

      const windows = await harness.runAction(
        [{ reference: `registry.example/windows@${DIGEST_B}`, sbom: 'generated', service: 'win' }],
        { publicKeys: '' },
      )
      expect(windows.code).not.toBe(0)
      expect(windows.stderr).toContain(kind === 'text' ? 'windows/amd64' : 'other system')
      expect(windows.stderr).not.toContain('"code"')
      await expect(readFile(harness.engineArgsLog, 'utf8')).resolves.not.toContain(
        '--platform windows',
      )
    },
  )

  it('fails without publishing a partial manifest and isolates concurrent stderr logs when parallel images fail', async () => {
    const harness = await createActionHarness()
    const images = [
      { reference: `registry.example/slow-gen@${DIGEST_A}`, sbom: 'generated', service: 'svc-ok' },
      {
        reference: `registry.example/fail-image-1@${DIGEST_B}`,
        sbom: 'generated',
        service: 'svc-bad-1',
      },
      {
        reference: `registry.example/fail-image-2@${DIGEST_C}`,
        sbom: 'generated',
        service: 'svc-bad-2',
      },
    ]
    const result = await harness.runAction(images, { concurrency: 3 })
    expect(result.code).not.toBe(0)
    expect(result.githubOutput).toBe('')
    expect(harness.syftDownloads()).toBe(0)
    await expect(readFile(result.outputPath)).rejects.toThrow('ENOENT')
    await expect(readFile(join(result.workDir, 'images.json'))).rejects.toThrow('ENOENT')

    const block1 = `diag-start:registry.example/fail-image-1@${DIGEST_B}\ndiag-end:registry.example/fail-image-1@${DIGEST_B}`
    const block2 = `diag-start:registry.example/fail-image-2@${DIGEST_C}\ndiag-end:registry.example/fail-image-2@${DIGEST_C}`
    const pos1 = result.stderr.indexOf(block1)
    const pos2 = result.stderr.indexOf(block2)
    expect(pos1).toBeGreaterThanOrEqual(0)
    expect(pos2).toBeGreaterThan(pos1)
  })

  it('rejects invalid and out-of-range concurrency overrides before launching work', async () => {
    const harness = await createActionHarness()
    const images = [
      { reference: `registry.example/slow-gen@${DIGEST_A}`, sbom: 'generated', service: 'svc-ok' },
    ]
    const cases = [
      ['9223372036854775808', 'BOMSCAN_IMAGE_SBOM_CONCURRENCY must be between 1 and 64'],
      ['65', 'BOMSCAN_IMAGE_SBOM_CONCURRENCY must be between 1 and 64'],
      ['0', 'BOMSCAN_IMAGE_SBOM_CONCURRENCY must be a positive integer'],
    ] as const
    await Promise.all(
      cases.map(async ([concurrency, expectedError]) => {
        const result = await harness.runAction(images, { concurrency })
        expect(result.code).not.toBe(0)
        expect(result.stderr).toContain(expectedError)
        expect(result.githubOutput).toBe('')
        await expect(readFile(result.outputPath)).rejects.toThrow('ENOENT')
      }),
    )
    expect(harness.engineDownloads()).toBe(0)
    expect(harness.syftDownloads()).toBe(0)
    expect(harness.cosignDownloads()).toBe(0)
  })

  it("writes a bundle the server's artifact parser reads, for every way it gets an SBOM", async () => {
    const harness = await createActionHarness()
    const result = await harness.runAction([
      { reference: `registry.example/native@${DIGEST_A}`, sbom: 'generated', service: 'native' },
      { reference: `registry.example/att-one@${DIGEST_B}`, sbom: 'attested', service: 'attested' },
      {
        reference: `registry.example/unsupported@${DIGEST_C}`,
        sbom: 'generated',
        service: 'fallback',
      },
    ])
    expect(result.code).toBe(0)
    const written = parse(await readFile(result.outputPath, 'utf8'))
    const embedded = array(fields(written).get('images')).map((image) => fields(image).get('sbom'))

    const inventory = parseArtifact('Visorian/bomscan', 1, written)

    expect(inventory.contract).toBe(SBOMS)
    expect(inventory.build).toStrictEqual({
      runId: 42,
      runUrl: 'https://github.com/Visorian/bomscan/actions/runs/42',
      sha: BUILD_SHA,
    })
    expect(Number.isFinite(inventory.scannedAt)).toBe(true)
    expect(inventory.images.map((image) => image.sbom)).toStrictEqual(embedded)
    expect(
      inventory.images.map((image) => ({
        digest: image.digest,
        purls: image.components.map((component) => component.purl),
        reference: image.reference,
        service: image.service,
        source: image.source,
      })),
    ).toStrictEqual([
      {
        digest: DIGEST_A,
        purls: ['pkg:generic/native@1.0.0'],
        reference: `registry.example/native@${DIGEST_A}`,
        service: 'native',
        source: 'engine',
      },
      {
        digest: DIGEST_B,
        purls: ['pkg:generic/attested-pkg-one@2.0.0'],
        reference: `registry.example/att-one@${DIGEST_B}`,
        service: 'attested',
        source: 'attestation',
      },
      {
        digest: DIGEST_C,
        purls: ['pkg:generic/syft-unsupported@1.0.0'],
        reference: `registry.example/unsupported@${DIGEST_C}`,
        service: 'fallback',
        source: 'syft',
      },
    ])
  })

  it('supports normalize=false to preserve raw CycloneDX coordinates and validates action inputs', async () => {
    const harness = await createActionHarness()
    const images = [
      { reference: `registry.example/norm-test@${DIGEST_A}`, sbom: 'generated', service: 'norm' },
    ]

    const normalized = await harness.runAction(images, { normalize: 'true', upload: 'false' })
    expect(normalized.code).toBe(0)
    const normDoc = fields(parse(await readFile(normalized.outputPath, 'utf8')))
    const normComponents = array(
      fields(fields(array(normDoc.get('images'))[0]).get('sbom')).get('components'),
    ).map((entry) => fields(entry))
    expect(string(normComponents[0]?.get('name'))).toBe('openssl')
    expect(string(normComponents[0]?.get('purl'))).toContain('distro=debian-12')
    expect(string(normComponents[0]?.get('purl'))).not.toContain('distro=debian-12.7')
    expect(string(normComponents[1]?.get('version'))).toBe('1.26.0')

    const raw = await harness.runAction(images, { normalize: 'false', upload: 'false' })
    expect(raw.code).toBe(0)
    const rawDoc = fields(parse(await readFile(raw.outputPath, 'utf8')))
    const rawComponents = array(
      fields(fields(array(rawDoc.get('images'))[0]).get('sbom')).get('components'),
    ).map((entry) => fields(entry))
    expect(string(rawComponents[0]?.get('name'))).toBe('libssl3')
    expect(string(rawComponents[0]?.get('purl'))).toContain('distro=debian-12.7')
    expect(string(rawComponents[1]?.get('version'))).toBe('go1.26.0')

    const badNormalize = await harness.runAction(images, { normalize: 'maybe' })
    expect(badNormalize.code).not.toBe(0)
    expect(badNormalize.stderr).toContain('normalize must be true or false')

    const badUpload = await harness.runAction(images, { upload: 'yes' })
    expect(badUpload.code).not.toBe(0)
    expect(badUpload.stderr).toContain('upload must be true or false')

    const badFallback = await harness.runAction(images, { syftFallback: 'no' })
    expect(badFallback.code).not.toBe(0)
    expect(badFallback.stderr).toContain('syft-fallback must be true or false')

    const badToken = await harness.runAction(images, { engineToken: 'bad "token"' })
    expect(badToken.code).not.toBe(0)
    expect(badToken.stderr).toContain('token must not contain whitespace, quotes, or backslashes')

    const actionYaml = await readFile(join(actionDir, 'action.yml'), 'utf8')
    expect(actionYaml).toContain(`if: ${DOLLAR}{{ inputs.upload == 'true' }}`)
    expect(actionYaml).toContain('overwrite: true')
    expect(actionYaml).toContain(`NORMALIZE: ${DOLLAR}{{ inputs.normalize }}`)
    expect(actionYaml).toContain(`SYFT_FALLBACK: ${DOLLAR}{{ inputs.syft-fallback }}`)
    expect(actionYaml).toContain(
      `ENGINE_TOKEN: ${DOLLAR}{{ inputs.token || (github.server_url == 'https://github.com' && github.token || '') }}`,
    )
  })
})
