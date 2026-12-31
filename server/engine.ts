/* Runs bomscan-engine for one inventory or a batch of builds and accepts output only when receipts check out. */
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, rm, stat, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

import { array, boolean, fields, parse, string } from '../shared/json.ts'

const MAX_RECEIPT_BYTES = 1_048_576
const MAX_SBOM_BYTES = 134_217_728
const DIGEST = /^sha256:[a-f0-9]{64}$/u
const SHA256 = /^[a-f0-9]{64}$/u
// The engine's diagnostics kept for an error message; enough for its last lines.
const KEPT_DIAGNOSTICS = 4096
const WRAPPED_EXIT = /^bomscan-engine: exit status \d+$/u
// After SIGTERM the engine stops its worker within 15 seconds; then it is killed, and the worker,
// whose parent-death signal fires, ends every RUN with it.
const TERMINATION_GRACE = 20_000
const MINUTE = 60_000

interface Platform {
  readonly os: string
  readonly architecture: string
  readonly variant?: string
}

interface SBOM {
  readonly file: 'sbom.cdx.json'
  readonly sha256: string
  readonly cached: boolean
}

interface ReceiptBase {
  readonly schemaVersion: 'bomscan.receipt/v1'
  readonly platform: Platform
  readonly sbom: SBOM
  /** The receipt as the engine wrote it, for storing beside the SBOM. */
  readonly raw: string
}

type InventoryReceipt = ReceiptBase &
  (
    | { readonly kind: 'build'; readonly filesystemDigest: string }
    | { readonly kind: 'image'; readonly imageDigest: string; readonly reference: string }
  )

interface EnginePaths {
  readonly executable: string
  readonly syft: string
  readonly cache: string
}

interface InventoryRequest {
  readonly output: string
  readonly source:
    | {
        readonly kind: 'build'
        readonly context: string
        readonly dockerfile: string
        /** The stage to build; the engine builds the final stage without one. */
        readonly target?: string
        readonly platform?: string
        readonly buildArgs?: Readonly<Record<string, string>>
        readonly depCacheCratesScope?: string
        readonly depCacheCratesUpstream?: string
        readonly depCacheGoproxyScope?: string
        readonly depCacheGoproxyUpstream?: string
      }
    | { readonly kind: 'image'; readonly reference: string; readonly platform?: string }
}

/** When the engine is stopped: on `signal`, and after `timeout` milliseconds of running. */
interface EngineLimits {
  readonly onTarget?: (index: number) => void
  readonly timeout: number
  readonly signal?: AbortSignal
}

interface InventoryResult {
  readonly receipt: InventoryReceipt
  /** The SBOM's CycloneDX JSON, checked against the receipt's checksum. */
  readonly document: string
}

interface BatchBuildTarget {
  readonly id: string
  readonly output: string
  readonly context: string
  readonly dockerfile: string
  /** The stage to build; the engine builds the final stage without one. */
  readonly target?: string
  readonly platform?: string
  readonly buildArgs?: Readonly<Record<string, string>>
  readonly stageConcurrency?: number
}

interface BatchInventoryRequest {
  readonly manifestPath: string
  /** Context directories private to this batch where verified COPY digest reuse is safe. */
  readonly privateContexts?: readonly string[]
  readonly depCacheCratesScope?: string
  readonly depCacheCratesUpstream?: string
  readonly depCacheGoproxyScope?: string
  readonly depCacheGoproxyUpstream?: string
  readonly targets: readonly BatchBuildTarget[]
}

function digest(value: unknown): value is string {
  return typeof value === 'string' && DIGEST.test(value)
}

/** The engine's object fields, failing with `message` when the value is no object. */
function objectFields(value: unknown, message: string): ReadonlyMap<string, unknown> {
  try {
    return fields(value)
  } catch (error) {
    throw new Error(message, { cause: error })
  }
}

/** Checks the text of an engine receipt and keeps it verbatim as `raw`. */
function parseReceipt(text: string): InventoryReceipt {
  const value = objectFields(parse(text), 'The engine returned an unsupported receipt.')
  if (value.get('schemaVersion') !== 'bomscan.receipt/v1') {
    throw new Error('The engine returned an unsupported receipt.')
  }
  const platform = objectFields(value.get('platform'), 'The engine returned an invalid receipt.')
  const sbom = objectFields(value.get('sbom'), 'The engine returned an invalid receipt.')
  const os = platform.get('os')
  const architecture = platform.get('architecture')
  const variant = platform.get('variant')
  const sha256 = sbom.get('sha256')
  const cached = sbom.get('cached')
  if (
    typeof os !== 'string' ||
    typeof architecture !== 'string' ||
    (variant !== undefined && typeof variant !== 'string') ||
    sbom.get('file') !== 'sbom.cdx.json' ||
    typeof sha256 !== 'string' ||
    !SHA256.test(sha256) ||
    typeof cached !== 'boolean'
  ) {
    throw new Error('The engine returned an invalid receipt.')
  }
  const base: ReceiptBase = {
    platform: { architecture, os, ...(variant === undefined ? {} : { variant }) },
    raw: text,
    sbom: { cached, file: 'sbom.cdx.json', sha256 },
    schemaVersion: 'bomscan.receipt/v1',
  }
  const filesystemDigest = value.get('filesystemDigest')
  const imageDigest = value.get('imageDigest')
  const reference = value.get('reference')
  if (digest(filesystemDigest) && !value.has('imageDigest')) {
    return { ...base, filesystemDigest, kind: 'build' }
  }
  if (digest(imageDigest) && !value.has('filesystemDigest') && typeof reference === 'string') {
    return { ...base, imageDigest, kind: 'image', reference }
  }
  throw new Error('The engine receipt has an ambiguous inventory subject.')
}

/** The engine's environment: all of the server's, so registry credentials and proxies reach it. */
function engineEnvironment(): Record<string, string> {
  const environment: Record<string, string> = {}
  for (const [name, value] of Object.entries(process.env)) {
    if (typeof value === 'string') {
      environment[name] = value
    }
  }
  // The engine exits with the server, and at once if the server died before it started.
  environment['BOMSCAN_ENGINE_PARENT'] = String(process.pid)
  return environment
}

/** The engine's arguments for one request. */
function engineArguments(request: InventoryRequest, paths: EnginePaths): string[] {
  const { source } = request
  const args = [
    source.kind === 'build' ? 'build' : 'fetch',
    '--syft',
    paths.syft,
    '--cache',
    paths.cache,
    '--output',
    request.output,
  ]
  if (source.platform !== undefined) {
    args.push('--platform', source.platform)
  }
  if (source.kind === 'build') {
    args.push('--file', source.dockerfile)
    if (source.target !== undefined) {
      args.push('--target', source.target)
    }
    if (source.depCacheCratesScope !== undefined) {
      args.push('--dep-cache-crates-scope', source.depCacheCratesScope)
      if (source.depCacheCratesUpstream !== undefined) {
        args.push('--dep-cache-crates-upstream', source.depCacheCratesUpstream)
      }
    }
    if (source.depCacheGoproxyScope !== undefined) {
      args.push('--dep-cache-goproxy-scope', source.depCacheGoproxyScope)
      if (source.depCacheGoproxyUpstream !== undefined) {
        args.push('--dep-cache-goproxy-upstream', source.depCacheGoproxyUpstream)
      }
    }
    for (const [key, value] of Object.entries(source.buildArgs ?? {})) {
      args.push('--build-arg', `${key}=${value}`)
    }
    args.push(source.context)
  } else {
    args.push('--image', source.reference)
  }
  return args
}

/** The last diagnostic line, skipping the namespace entry's repetition of its worker's failure. */
function lastDiagnostic(diagnostics: string): string {
  return (
    diagnostics
      .trim()
      .split('\n')
      .findLast((line) => !WRAPPED_EXIT.test(line)) ?? ''
  )
}

/**
 * Runs the engine with its diagnostics on the server's stderr, resolving once it exits cleanly. A
 * failure names the engine's last diagnostic line, such as the Dockerfile line it refused. On
 * `limits.signal` or after `limits.timeout`, the engine gets SIGTERM, then SIGKILL after a grace
 * period; the promise settles only once it exited, so its build context may be removed then.
 */
async function runEngine(
  executable: string,
  args: readonly string[],
  limits: EngineLimits,
): Promise<void> {
  limits.signal?.throwIfAborted()
  await new Promise<void>((resolve, reject) => {
    const child = spawn(executable, args, {
      env: engineEnvironment(),
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let diagnostics = ''
    let stopped: string | null = null
    let escalation: ReturnType<typeof setTimeout> | undefined
    const stop = (reason: string): void => {
      if (stopped !== null) {
        return
      }
      stopped = reason
      child.kill('SIGTERM')
      escalation = setTimeout(() => {
        child.kill('SIGKILL')
      }, TERMINATION_GRACE)
    }
    const timer = setTimeout(() => {
      stop(`it exceeded its ${String(limits.timeout / MINUTE)}-minute limit`)
    }, limits.timeout)
    const abort = (): void => {
      stop('the refresh was cancelled')
    }
    limits.signal?.addEventListener('abort', abort, { once: true })
    child.stderr.on('data', (chunk: Buffer) => {
      process.stderr.write(chunk)
      diagnostics = (diagnostics + chunk.toString('utf8')).slice(-KEPT_DIAGNOSTICS)
    })
    child.once('error', (error) => {
      if (child.pid === undefined) {
        clearTimeout(timer)
        limits.signal?.removeEventListener('abort', abort)
        reject(error)
      }
    })
    child.once('close', (code, signal) => {
      clearTimeout(timer)
      clearTimeout(escalation)
      limits.signal?.removeEventListener('abort', abort)
      if (stopped !== null) {
        reject(new Error(`Inventory engine was stopped: ${stopped}.`))
        return
      }
      if (code === 0) {
        resolve()
        return
      }
      const last = lastDiagnostic(diagnostics)
      reject(
        new Error(
          `Inventory engine exited with ${signal ?? `status ${String(code)}`}${last === '' ? '.' : `: ${last}`}`,
        ),
      )
    })
  })
}

async function readBounded(path: string, limit: number, message: string): Promise<Buffer> {
  if ((await stat(path)).size > limit) {
    throw new Error(message)
  }
  return await readFile(path)
}

async function verifyInventoryOutput(
  output: string,
  expectedKind: 'build' | 'image',
): Promise<InventoryResult> {
  const receiptData = await readBounded(
    join(output, 'receipt.json'),
    MAX_RECEIPT_BYTES,
    'The engine receipt exceeds its size limit.',
  )
  const receipt = parseReceipt(receiptData.toString('utf8'))
  if (receipt.kind !== expectedKind) {
    throw new Error('The engine returned a different inventory source.')
  }
  const data = await readBounded(
    join(output, receipt.sbom.file),
    MAX_SBOM_BYTES,
    'The generated SBOM exceeds its size limit.',
  )
  if (createHash('sha256').update(data).digest('hex') !== receipt.sbom.sha256) {
    throw new Error('The generated SBOM does not match its receipt.')
  }
  const document = data.toString('utf8')
  const bom = objectFields(parse(document), 'The engine did not produce CycloneDX.')
  if (bom.get('bomFormat') !== 'CycloneDX' || typeof bom.get('specVersion') !== 'string') {
    throw new Error('The engine did not produce CycloneDX.')
  }
  return { document, receipt }
}

/** Collects one inventory into `request.output`, which must not exist yet. */
async function collectInventory(
  request: InventoryRequest,
  engine: EnginePaths & EngineLimits,
): Promise<InventoryResult> {
  await runEngine(engine.executable, engineArguments(request, engine), engine)
  return await verifyInventoryOutput(request.output, request.source.kind)
}

interface BatchEvent {
  readonly event: string
  readonly index: number
  readonly id: string
  readonly error?: string
  readonly timedOut?: boolean
}

function parseBatchEvent(line: string): BatchEvent | null {
  const trimmed = line.trim()
  if (trimmed === '') {
    return null
  }
  try {
    const raw = fields(parse(trimmed))
    const event = raw.get('event')
    const index = raw.get('index')
    const id = raw.get('id')
    if (typeof event !== 'string' || typeof index !== 'number' || typeof id !== 'string') {
      return null
    }
    const error = raw.get('error')
    const timedOut = raw.get('timedOut')
    return {
      event,
      id,
      index,
      ...(typeof error === 'string' ? { error } : {}),
      ...(typeof timedOut === 'boolean' ? { timedOut } : {}),
    }
  } catch {
    return null
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/**
 * Runs one `bomscan-engine build-batch` invocation for multiple Dockerfiles inside a single
 * builder namespace, preserving per-target timeout, error attribution, and receipt/SBOM checks.
 */
async function runBatchEngine(
  executable: string,
  args: readonly string[],
  targets: readonly BatchBuildTarget[],
  limits: EngineLimits,
): Promise<void> {
  limits.signal?.throwIfAborted()
  const fallbackId = targets[0]?.id ?? 'batch'
  await new Promise<void>((resolve, reject) => {
    const child = spawn(executable, args, {
      env: engineEnvironment(),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let diagnostics = ''
    let stdoutBuffer = ''
    const active = new Map<number, string>()
    const done = new Set<number>()
    let failed: { readonly id: string; readonly error: string; readonly timedOut: boolean } | null =
      null
    let stopped: string | null = null
    let escalation: ReturnType<typeof setTimeout> | undefined
    const stop = (reason: string): void => {
      if (stopped !== null) {
        return
      }
      stopped = reason
      child.kill('SIGTERM')
      escalation = setTimeout(() => {
        child.kill('SIGKILL')
      }, TERMINATION_GRACE)
    }
    // The engine enforces each target's exact timeout internally; this outer watchdog
    // only guards against an unresponsive worker.
    const watchdogMs = limits.timeout * 2 + TERMINATION_GRACE
    let timer = setTimeout(() => {
      stop(`it exceeded its ${String(limits.timeout / MINUTE)}-minute limit`)
    }, watchdogMs)
    const resetWatchdog = (): void => {
      clearTimeout(timer)
      timer = setTimeout(() => {
        stop(`it exceeded its ${String(limits.timeout / MINUTE)}-minute limit`)
      }, watchdogMs)
    }
    const abort = (): void => {
      stop('the refresh was cancelled')
    }
    limits.signal?.addEventListener('abort', abort, { once: true })

    const handleLine = (line: string): void => {
      const event = parseBatchEvent(line)
      if (event === null) {
        return
      }
      if (event.event === 'start') {
        active.set(event.index, event.id)
        limits.onTarget?.(event.index)
        resetWatchdog()
      } else if (event.event === 'done') {
        active.delete(event.index)
        done.add(event.index)
        resetWatchdog()
      } else if (event.event === 'error' && failed === null) {
        failed = {
          error: event.error ?? '',
          id: event.id,
          timedOut: event.timedOut === true,
        }
      }
    }

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuffer += chunk.toString('utf8')
      let newline = stdoutBuffer.indexOf('\n')
      while (newline !== -1) {
        handleLine(stdoutBuffer.slice(0, newline))
        stdoutBuffer = stdoutBuffer.slice(newline + 1)
        newline = stdoutBuffer.indexOf('\n')
      }
    })
    child.stderr.on('data', (chunk: Buffer) => {
      process.stderr.write(chunk)
      diagnostics = (diagnostics + chunk.toString('utf8')).slice(-KEPT_DIAGNOSTICS)
    })
    child.once('error', (error) => {
      if (child.pid === undefined) {
        clearTimeout(timer)
        limits.signal?.removeEventListener('abort', abort)
        reject(error)
      }
    })
    child.once('close', (code, signal) => {
      clearTimeout(timer)
      clearTimeout(escalation)
      limits.signal?.removeEventListener('abort', abort)
      if (stdoutBuffer !== '') {
        handleLine(stdoutBuffer)
      }
      const activeId = active.values().next().value ?? fallbackId
      if (stopped !== null) {
        reject(new Error(`${activeId}: Inventory engine was stopped: ${stopped}.`))
        return
      }
      if (failed !== null) {
        if (failed.timedOut) {
          reject(
            new Error(
              `${failed.id}: Inventory engine was stopped: it exceeded its ${String(limits.timeout / MINUTE)}-minute limit.`,
            ),
          )
          return
        }
        const detail = failed.error === '' ? lastDiagnostic(diagnostics) : failed.error
        reject(
          new Error(
            `${failed.id}: Inventory engine exited with ${signal ?? `status ${String(code)}`}${detail === '' ? '.' : `: ${detail}`}`,
          ),
        )
        return
      }
      if (code === 0) {
        const missing = targets.findIndex((_, index) => !done.has(index))
        if (missing !== -1) {
          const targetId = targets[missing]?.id ?? fallbackId
          reject(new Error(`${targetId}: Inventory engine exited without completing the target.`))
          return
        }
        resolve()
        return
      }
      const last = lastDiagnostic(diagnostics)
      reject(
        new Error(
          `${activeId}: Inventory engine exited with ${signal ?? `status ${String(code)}`}${last === '' ? '.' : `: ${last}`}`,
        ),
      )
    })
  })
}

/** Collects multiple build inventories in one engine batch and verifies every receipt and SBOM. */
async function collectInventoryBatch(
  request: BatchInventoryRequest,
  engine: EnginePaths & EngineLimits,
): Promise<InventoryResult[]> {
  if (request.targets.length === 0) {
    return []
  }
  const manifest = {
    schemaVersion: 'bomscan.batch/v1',
    ...(request.privateContexts === undefined ? {} : { privateContexts: request.privateContexts }),
    ...(request.depCacheCratesScope === undefined
      ? {}
      : { depCacheCratesScope: request.depCacheCratesScope }),
    ...(request.depCacheCratesScope !== undefined && request.depCacheCratesUpstream !== undefined
      ? { depCacheCratesUpstream: request.depCacheCratesUpstream }
      : {}),
    ...(request.depCacheGoproxyScope === undefined
      ? {}
      : { depCacheGoproxyScope: request.depCacheGoproxyScope }),
    ...(request.depCacheGoproxyScope !== undefined && request.depCacheGoproxyUpstream !== undefined
      ? { depCacheGoproxyUpstream: request.depCacheGoproxyUpstream }
      : {}),
    targets: request.targets.map((target) => ({
      context: target.context,
      dockerfile: target.dockerfile,
      id: target.id,
      output: target.output,
      timeoutMs: engine.timeout,
      ...(target.target === undefined ? {} : { target: target.target }),
      ...(target.platform === undefined ? {} : { platform: target.platform }),
      ...(target.buildArgs === undefined ? {} : { buildArgs: target.buildArgs }),
      ...(target.stageConcurrency === undefined
        ? {}
        : { stageConcurrency: target.stageConcurrency }),
    })),
  }
  await writeFile(request.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 })
  try {
    await runBatchEngine(
      engine.executable,
      [
        'build-batch',
        '--manifest',
        request.manifestPath,
        '--syft',
        engine.syft,
        '--cache',
        engine.cache,
      ],
      request.targets,
      engine,
    )
    return await Promise.all(
      request.targets.map(
        async (target) =>
          await verifyInventoryOutput(target.output, 'build').catch((error: unknown) => {
            throw new Error(`${target.id}: ${errorMessage(error)}`, { cause: error })
          }),
      ),
    )
  } finally {
    await rm(request.manifestPath, { force: true })
  }
}

interface OciSbomItem {
  readonly service?: string
  readonly image?: string
  readonly sbomRef?: string
}

interface OciSbomRequest {
  readonly manifestPath: string
  readonly output: string
  readonly items: readonly OciSbomItem[]
  readonly platform?: string
  readonly publicKeys?: readonly string[]
  readonly sbomRepo?: string
  readonly scanMissing?: boolean
}

interface OciSbomReceiptItem {
  readonly service: string
  readonly kind: string
  readonly reference: string
  readonly digest: string
  readonly subjectDigest?: string
  readonly bundleDigest?: string
  readonly artifactDigest?: string
  readonly source: string
  readonly cached: boolean
}

interface OciSbomReceipt {
  readonly schemaVersion: 'bomscan.sbom-receipt/v1'
  readonly platform: Platform
  readonly verified: boolean
  readonly items: readonly OciSbomReceiptItem[]
  readonly output: {
    readonly file: 'bomscan-sboms.json'
    readonly sha256: string
  }
  readonly raw: string
}

interface OciSbomResult {
  readonly receipt: OciSbomReceipt
  readonly bundle: unknown
}

function optionalReceiptString(map: ReadonlyMap<string, unknown>, key: string): string | undefined {
  const value = map.get(key)
  return typeof value === 'string' && value !== '' ? value : undefined
}

/** Checks the text of an `sbom` receipt and keeps it verbatim as `raw`. */
function parseSbomReceipt(text: string): OciSbomReceipt {
  const value = objectFields(parse(text), 'The engine returned an unsupported SBOM receipt.')
  if (value.get('schemaVersion') !== 'bomscan.sbom-receipt/v1') {
    throw new Error('The engine returned an unsupported SBOM receipt.')
  }
  const platform = objectFields(
    value.get('platform'),
    'The engine returned an invalid SBOM receipt.',
  )
  const output = objectFields(value.get('output'), 'The engine returned an invalid SBOM receipt.')
  const os = platform.get('os')
  const architecture = platform.get('architecture')
  const variant = platform.get('variant')
  const sha256 = output.get('sha256')
  const verified = value.get('verified')
  if (
    typeof os !== 'string' ||
    typeof architecture !== 'string' ||
    (variant !== undefined && typeof variant !== 'string') ||
    typeof verified !== 'boolean' ||
    output.get('file') !== 'bomscan-sboms.json' ||
    typeof sha256 !== 'string' ||
    !SHA256.test(sha256)
  ) {
    throw new Error('The engine returned an invalid SBOM receipt.')
  }
  const items = array(value.get('items')).map((entry): OciSbomReceiptItem => {
    const item = objectFields(entry, 'The engine returned an invalid SBOM receipt item.')
    const artifactDigest = optionalReceiptString(item, 'artifactDigest')
    const bundleDigest = optionalReceiptString(item, 'bundleDigest')
    const subjectDigest = optionalReceiptString(item, 'subjectDigest')
    const parsed: {
      artifactDigest?: string
      bundleDigest?: string
      cached: boolean
      digest: string
      kind: string
      reference: string
      service: string
      source: string
      subjectDigest?: string
    } = {
      cached: boolean(item.get('cached')),
      digest: string(item.get('digest')),
      kind: string(item.get('kind')),
      reference: string(item.get('reference')),
      service: string(item.get('service')),
      source: string(item.get('source')),
    }
    if (artifactDigest !== undefined) {
      parsed.artifactDigest = artifactDigest
    }
    if (bundleDigest !== undefined) {
      parsed.bundleDigest = bundleDigest
    }
    if (subjectDigest !== undefined) {
      parsed.subjectDigest = subjectDigest
    }
    return parsed
  })
  return {
    items,
    output: { file: 'bomscan-sboms.json', sha256 },
    platform: { architecture, os, ...(variant === undefined ? {} : { variant }) },
    raw: text,
    schemaVersion: 'bomscan.sbom-receipt/v1',
    verified,
  }
}

/** Resolves OCI SBOM artifacts and attestations via `bomscan-engine sbom` and verifies receipts. */
async function collectOciSboms(
  request: OciSbomRequest,
  engine: EnginePaths & EngineLimits,
): Promise<OciSbomResult> {
  const manifest = {
    items: request.items.map((item) => ({
      ...(item.service === undefined || item.service === '' ? {} : { service: item.service }),
      ...(item.image === undefined ? {} : { image: item.image }),
      ...(item.sbomRef === undefined ? {} : { sbomRef: item.sbomRef }),
    })),
    ...(request.platform === undefined ? {} : { platform: request.platform }),
    ...(request.publicKeys === undefined || request.publicKeys.length === 0
      ? {}
      : { publicKeys: request.publicKeys }),
    ...(request.sbomRepo === undefined ? {} : { sbomRepo: request.sbomRepo }),
    ...(request.scanMissing === undefined ? {} : { scanMissing: request.scanMissing }),
  }
  await writeFile(request.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 })
  try {
    await runEngine(
      engine.executable,
      [
        'sbom',
        '--manifest',
        request.manifestPath,
        '--output',
        request.output,
        '--cache',
        engine.cache,
        '--syft',
        engine.syft,
      ],
      engine,
    )
    const receiptData = await readBounded(
      join(request.output, 'receipt.json'),
      MAX_RECEIPT_BYTES,
      'The engine SBOM receipt exceeds its size limit.',
    )
    const receipt = parseSbomReceipt(receiptData.toString('utf8'))
    const data = await readBounded(
      join(request.output, receipt.output.file),
      MAX_SBOM_BYTES,
      'The resolved SBOM bundle exceeds its size limit.',
    )
    if (createHash('sha256').update(data).digest('hex') !== receipt.output.sha256) {
      throw new Error('The resolved SBOM bundle does not match its receipt.')
    }
    return { bundle: parse(data.toString('utf8')), receipt }
  } finally {
    await rm(request.manifestPath, { force: true })
  }
}

export { collectInventory, collectInventoryBatch, collectOciSboms, engineEnvironment, parseReceipt }
export type { InventoryResult, OciSbomItem, OciSbomReceipt, OciSbomRequest, OciSbomResult }
