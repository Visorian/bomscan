#!/usr/bin/env node
/*
 * bomscan-engine-vm: the engine's CLI, run inside an unkernel Linux guest. The server can point
 * BOMSCAN_ENGINE_PATH here. This process is the supervisor: it answers `version` and `runtime`
 * itself. For a guest run it holds setup.lock across disk preparation, the VM process and cleanup.
 */
import { spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstat, mkdir, mkdtemp, open, readdir, readFile, rm } from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { bundledBoot, bundledKernelUrl, createImageFromKwsparse } from 'unkernel/node'

import { engineVersion, identities, pins, settings } from './config.ts'
import type { Settings } from './config.ts'
import { cacheImage } from './disk.ts'
import { engineJob, UsageError } from './job.ts'
import type { Job, StagedOutput } from './job.ts'
import { serve } from './vm.ts'
import type { VmTask } from './vm.ts'

/** The server sends SIGKILL 20 s after SIGTERM; the VM process gets until then less a margin. */
const STOP_GRACE = 15_000
const PARENT_POLL = 500
const CANCELLED = 143
const SIGNALS: Partial<Record<NodeJS.Signals, number>> = { SIGINT: 2, SIGKILL: 9, SIGTERM: 15 }

function log(message: string): void {
  process.stderr.write(`bomscan-engine-vm: ${message}\n`)
}

async function exists(path: string): Promise<boolean> {
  try {
    await lstat(path)
    return true
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
      return false
    }
    throw error
  }
}

/** A child's exit status: its code, or 128 plus the signal's number. */
async function exitOf(child: ChildProcess): Promise<number> {
  return await new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('exit', (code, signal) => {
      resolve(code ?? 128 + (signal === null ? 0 : (SIGNALS[signal] ?? 0)))
    })
  })
}

/**
 * Locks the lock file's open file description with flock(1). The lock lasts while any process
 * holding that description keeps it open: this one, and the VM process it is passed to.
 */
async function lock(file: FileHandle, wait: boolean, signal: AbortSignal): Promise<boolean> {
  const child = spawn('flock', [...(wait ? [] : ['--nonblock']), '3'], {
    signal,
    stdio: ['ignore', 'ignore', 'inherit', file.fd],
  })
  try {
    return (await exitOf(child)) === 0
  } catch (error) {
    if (signal.aborted) {
      return false
    }
    throw error
  }
}

/**
 * Creates the setup image from the kernel's bundled data disk template if it doesn't exist, from
 * kernel bytes checked against the pin first, so a wrong kernel never seeds a lasting image.
 */
async function ensureSetupImage(path: string): Promise<void> {
  if (await exists(path)) {
    return
  }
  const bytes = await readFile(fileURLToPath(bundledKernelUrl))
  const digest = createHash('sha256').update(bytes).digest('hex')
  if (digest !== (await pins()).kernelSha256) {
    throw new Error(`the unkernel kernel's SHA-256 is ${digest}, not the pinned one`)
  }
  const module = await WebAssembly.compile(bytes)
  const template = bundledBoot(module).datadisk
  if (template === undefined) {
    throw new Error('the unkernel kernel has no bundled data disk template')
  }
  await createImageFromKwsparse(path, template)
  log(`created the setup image ${path}`)
}

/**
 * Removes run directories left by runners that ended without cleaning up.
 * Only the runner creates directories in `runs`, and only while it holds the lock.
 */
async function removeStaleRuns(runs: string): Promise<void> {
  const stale = (await readdir(runs, { withFileTypes: true })).filter(
    (entry) => entry.isDirectory() && entry.name.startsWith('run-'),
  )
  await Promise.all(
    stale.map(async (entry) => {
      await rm(join(runs, entry.name), { force: true, recursive: true })
    }),
  )
}

/**
 * Creates each output's staging directory beside it, its parent too as the native engine does,
 * recording every directory it made so cleanup removes only those.
 */
async function stage(job: Job, created: string[]): Promise<StagedOutput[]> {
  const settled = await Promise.allSettled(
    job.outputs.map(async (output) => {
      await mkdir(dirname(output.host), { recursive: true })
      const staging = await mkdtemp(join(dirname(output.host), `.${basename(output.host)}.vm-`))
      created.push(staging)
      return { ...output, staging }
    }),
  )
  // Every allocation has settled, so `created` holds each directory made before one failed.
  const failure = settled.find((result) => result.status === 'rejected')
  if (failure !== undefined) {
    throw failure.reason
  }
  return settled.flatMap((result) => (result.status === 'fulfilled' ? [result.value] : []))
}

/** Stops on SIGTERM, SIGINT, or when the server that started the runner is gone. */
function stopSignal(): AbortSignal | null {
  const controller = new AbortController()
  const stop = (): void => {
    controller.abort()
  }
  process.on('SIGTERM', stop)
  process.on('SIGINT', stop)
  const parent = Number(process.env['BOMSCAN_ENGINE_PARENT'] ?? '')
  if (Number.isInteger(parent) && parent > 0) {
    if (process.ppid !== parent) {
      log('the server that started the runner is gone')
      return null
    }
    setInterval(() => {
      if (process.ppid !== parent) {
        stop()
      }
    }, PARENT_POLL).unref()
  }
  return controller.signal
}

/** Starts the VM process with the lock shared, hands it the task, and waits for its exit. */
async function runVm(task: VmTask, file: FileHandle, signal: AbortSignal): Promise<number> {
  const child = spawn(process.execPath, [import.meta.filename, '--vm'], {
    stdio: ['ignore', 'inherit', 'inherit', 'ipc', file.fd],
  })
  const exit = exitOf(child)
  const stop = (): void => {
    child.send('stop')
    setTimeout(() => {
      child.kill('SIGKILL')
    }, STOP_GRACE).unref()
  }
  signal.addEventListener('abort', stop, { once: true })
  child.send(task)
  if (signal.aborted) {
    stop()
  }
  return await exit
}

async function guestRun(job: Job, config: Settings): Promise<number> {
  const signal = stopSignal()
  if (signal === null) {
    return 1
  }
  const taken = await Promise.all(job.outputs.map(async (output) => await exists(output.host)))
  const existing = job.outputs.find((_, index) => taken[index] === true)
  if (existing !== undefined) {
    throw new Error(`output already exists: ${existing.host}`)
  }
  const tools = await identities(config)
  await mkdir(config.state, { recursive: true })
  const file = await open(join(config.state, 'setup.lock'), 'a')
  const created: string[] = []
  let runDirectory: string | null = null
  try {
    if (!(await lock(file, false, signal))) {
      log(`waiting for another runner to release ${config.state}`)
      if (!(await lock(file, true, signal))) {
        return CANCELLED
      }
    }
    if (signal.aborted) {
      return CANCELLED
    }
    const runs = join(config.state, 'runs')
    await mkdir(runs, { recursive: true })
    await removeStaleRuns(runs)
    const setupImage = join(config.state, 'setup.img')
    await ensureSetupImage(setupImage)
    runDirectory = await mkdtemp(join(runs, 'run-'))
    const outputs = await stage(job, created)
    return await runVm(
      {
        engineSha256: tools.engine.sha256,
        job,
        outputs,
        runDirectory,
        scratch: job.command === 'check-namespaces' ? null : await cacheImage(config),
        settings: config,
        setupImage,
        syftSha256: tools.syft?.sha256 ?? null,
      },
      file,
      signal,
    )
  } finally {
    await Promise.all(
      created.map(async (staging) => {
        await rm(staging, { force: true, recursive: true })
      }),
    )
    if (runDirectory !== null) {
      await rm(runDirectory, { force: true, recursive: true })
    }
    await file.close()
  }
}

async function main(args: readonly string[]): Promise<number | null> {
  if (args[0] === '--vm') {
    serve()
    return null
  }
  if (args[0] === 'version' && args.length === 1) {
    process.stdout.write(`${await engineVersion(settings())}\n`)
    return 0
  }
  if (args[0] === 'runtime' && args.length === 1) {
    process.stdout.write(`${JSON.stringify(await identities(settings()))}\n`)
    return 0
  }
  const config = settings()
  return await guestRun(await engineJob(args, config.syft !== null), config)
}

try {
  const status = await main(process.argv.slice(2))
  if (status !== null) {
    process.exit(status)
  }
} catch (error) {
  log(error instanceof Error ? error.message : String(error))
  process.exit(error instanceof UsageError ? 2 : 1)
}
