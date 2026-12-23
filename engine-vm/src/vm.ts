/*
 * The VM process: boots the guest, sets it up once, runs one engine invocation in it with output
 * streamed as it arrives, publishes completed outputs, and shuts the guest down. The supervisor in
 * main.ts holds setup.lock until this process exits and the SDK has closed both disks.
 */
import { mkdir, rename, rmdir, writeFile } from 'node:fs/promises'
import { basename, dirname, join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

import { bundledKernelUrl, createKernel, fetchDistro, nodeFs } from 'unkernel/node'
import type { MountSpec, PtyEnd, Subprocess, WorkerKernel } from 'unkernel/node'

import { hashedFile, pins } from './config.ts'
import type { Settings } from './config.ts'
import { GUEST } from './job.ts'
import type { Job, StagedOutput } from './job.ts'

/** What the supervisor hands the VM process over IPC. */
interface VmTask {
  readonly job: Job
  /** The job's outputs, each with the staging directory the supervisor created beside it. */
  readonly outputs: readonly StagedOutput[]
  readonly settings: Settings
  readonly setupImage: string
  /** The invocation's directory: the rewritten manifest, mounted read-only. */
  readonly runDirectory: string
  /** The scratch disk for `build` and `build-batch`, null for `check-namespaces`. */
  readonly scratch: string | null
  readonly engineSha256: string
  readonly syftSha256: string | null
}

/** Packages the engine needs in the guest; changing the list redoes the one-time setup. */
const PACKAGES = ['uidmap', 'git', 'util-linux', 'e2fsprogs', 'ca-certificates']
const SUBORDINATE_IDS = 'user:100000:65536'
const SETUP_KEY = `v1 ${PACKAGES.join(' ')} ${SUBORDINATE_IDS}`
const STATE = '/var/lib/bomscan-vm'
/** On the setup image's ext4, since the root overlay refuses the overlay the check mounts. */
const CHECK_CACHE = '/data/bomscan-check'
const SCRATCH_DEVICE = '/dev/wdb'
const TOOLS = { engine: '/mnt/bomscan/tools/engine', syft: '/mnt/bomscan/tools/syft' } as const
/** Settings the guest's engine gets from the host environment; registry credentials don't reach it. */
const FORWARDED = ['HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy']
const SHUTDOWN_TIMEOUT = 8000
/** How long stopping a guest that didn't shut down may take before the process exits anyway. */
const STOP_TIMEOUT = 3000
/** The exit status of a run cancelled before the engine started, as after SIGTERM. */
const CANCELLED = 143

function log(message: string): void {
  process.stderr.write(`bomscan-engine-vm: ${message}\n`)
}

class GuestError extends Error {}

/** Runs a shell script in the guest and fails with its output unless it exits 0. */
async function guestShell(
  vm: WorkerKernel,
  what: string,
  script: string,
  user: 'root' | 'user' = 'root',
): Promise<string> {
  const result = await vm.exec('sh', ['-ec', script], { user })
  if (result.exitCode !== 0) {
    const detail = `${result.stdout}${result.stderr}`.trim().split('\n').slice(-5).join('\n')
    throw new GuestError(`${what} failed${detail === '' ? '' : `: ${detail}`}`)
  }
  return result.stdout.trim()
}

function quote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`
}

/** Checks the kernel and distro image against the runner's pins before booting them. */
async function verifiedBoot(state: string): Promise<string> {
  const pin = await pins()
  const kernel = await hashedFile(state, 'kernel', fileURLToPath(bundledKernelUrl))
  if (kernel !== pin.kernelSha256) {
    throw new GuestError(`the unkernel kernel's SHA-256 is ${kernel}, not the pinned one`)
  }
  const distro = await fetchDistro(pin.distro.name)
  const digest = await hashedFile(state, 'distro', distro)
  if (digest !== pin.distro.sha256) {
    throw new GuestError(`the ${pin.distro.name} image's SHA-256 is ${digest}, not the pinned one`)
  }
  return distro
}

function mounts(task: VmTask): Map<string, MountSpec> {
  const result = new Map<string, MountSpec>([
    [GUEST.run, { fs: nodeFs(task.runDirectory), readOnly: true }],
    [TOOLS.engine, { fs: nodeFs(dirname(task.settings.engine)), readOnly: true }],
  ])
  if (task.settings.syft !== null) {
    result.set(TOOLS.syft, { fs: nodeFs(dirname(task.settings.syft)), readOnly: true })
  }
  for (const context of task.job.contexts) {
    result.set(context.guest, { fs: nodeFs(context.host), readOnly: true })
  }
  for (const output of task.outputs) {
    result.set(output.published, { fs: nodeFs(output.staging) })
  }
  return result
}

/** Installs the packages and subordinate IDs once; the setup image keeps them. */
async function setUp(vm: WorkerKernel): Promise<boolean> {
  const data = await guestShell(vm, 'checking the setup image', 'findmnt -no SOURCE /data || true')
  if (data === '') {
    throw new GuestError('the setup image is not mounted at /data, so the setup would not persist')
  }
  const done = await guestShell(vm, 'reading the setup state', `cat ${STATE}/setup || true`)
  if (done === SETUP_KEY) {
    return false
  }
  log('setting up the guest (once per setup image)')
  await guestShell(
    vm,
    'installing the guest packages',
    `export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ${PACKAGES.join(' ')} >/dev/null
grep -q '^user:' /etc/subuid || echo ${SUBORDINATE_IDS} >> /etc/subuid
grep -q '^user:' /etc/subgid || echo ${SUBORDINATE_IDS} >> /etc/subgid
mkdir -p ${STATE} /opt/bomscan
printf '%s\\n' ${quote(SETUP_KEY)} > ${STATE}/setup
sync`,
  )
  return true
}

const PLACE_TOOL = `place() {
  identity() { stat -c '%d:%i:%s:%y:%z' "$1"; }
  if [ -f "$2" ] && [ "$(cat "$4" 2>/dev/null)" = "$3 $(identity "$2")" ]; then
    echo "$2 unchanged, skipping sha256sum"
    return
  fi
  install -m 0755 "$1" "$2.new"
  mv "$2.new" "$2"
  before=$(identity "$2")
  echo "placed $2, running sha256sum"
  [ "$(sha256sum "$2" | cut -d' ' -f1)" = "$3" ] || { echo "$2 doesn't match its pin"; exit 1; }
  [ "$before" = "$(identity "$2")" ] || { echo "$2 changed during verification"; exit 1; }
  printf '%s\\n' "$3 $before" > "$4"
}`

/** Keep the namespace check separate from the stat markers for the placed tools. */
async function placeTools(vm: WorkerKernel, task: VmTask, setupChanged: boolean): Promise<void> {
  const key = `${SETUP_KEY} ${task.engineSha256} ${task.syftSha256 ?? 'none'}`
  const placeSyft =
    task.settings.syft !== null && task.syftSha256 !== null
      ? `place ${TOOLS.syft}/${quote(basename(task.settings.syft))} ${GUEST.syft} ${task.syftSha256} ${STATE}/syft`
      : ''
  const placement = await guestShell(
    vm,
    'placing the guest tools',
    `${PLACE_TOOL}
place ${TOOLS.engine}/${quote(basename(task.settings.engine))} ${GUEST.engine} ${task.engineSha256} ${STATE}/engine
${placeSyft}`,
  )
  log(placement)
  const checked = await guestShell(vm, 'reading the check state', `cat ${STATE}/checked || true`)
  if (!setupChanged && checked === key) {
    return
  }
  await guestShell(vm, 'preparing the namespace check', `install -d -o user -g user ${CHECK_CACHE}`)
  await guestShell(
    vm,
    'checking user namespaces',
    `${GUEST.engine} check-namespaces --cache ${CHECK_CACHE}`,
    'user',
  )
  await guestShell(vm, 'recording the check', `printf '%s\\n' ${quote(key)} > ${STATE}/checked`)
}

/** Mount first so ext4 can replay its journal after an interrupted build. */
async function mountScratch(vm: WorkerKernel, bytes: number): Promise<void> {
  const mounted = await guestShell(
    vm,
    'preparing the scratch disk',
    `size=$(blockdev --getsize64 ${SCRATCH_DEVICE})
[ "$size" = ${String(bytes)} ] || { echo "${SCRATCH_DEVICE} is $size bytes, not the scratch disk"; exit 1; }
mkdir -p /scratch
mount_cache() { mount -t ext4 -o noatime ${SCRATCH_DEVICE} /scratch; }
if mount_cache; then
  echo 'reusing cache.img'
else
  echo 'formatting cache.img with mkfs.ext4'
  mkfs.ext4 -q -F -m 0 -E lazy_itable_init=1,lazy_journal_init=1 ${SCRATCH_DEVICE}
  mount_cache
fi
mkdir -p ${GUEST.cache}
where=$(findmnt -no SOURCE,FSTYPE -T ${GUEST.cache})
[ "$where" = "${SCRATCH_DEVICE} ext4" ] || { echo "the cache is on $where, not the scratch disk"; exit 1; }
rm -rf ${GUEST.cache}/work ${GUEST.outputs}
mkdir ${GUEST.outputs}
chown user:user /scratch ${GUEST.cache} ${GUEST.outputs}`,
  )
  log(mounted)
}

function errorCode(error: unknown): unknown {
  return error instanceof Error && 'code' in error ? error.code : undefined
}

/**
 * Copies a completed output to its staging directory, then publishes it. Creating the empty output
 * directory claims the path without replacing anything; renaming the complete, private staging
 * directory over that placeholder then makes the whole output appear at once, as the native
 * engine's publish does.
 */
async function publish(vm: WorkerKernel, output: StagedOutput): Promise<void> {
  await guestShell(
    vm,
    `copying ${output.id ?? 'the output'}`,
    `cp -R --preserve=mode,timestamps ${output.guest}/. ${output.published}/`,
    'user',
  )
  try {
    await mkdir(output.host)
  } catch (error) {
    if (errorCode(error) === 'EEXIST') {
      throw new GuestError(`output already exists: ${output.host}`)
    }
    throw error
  }
  try {
    await rename(output.staging, output.host)
  } catch (error) {
    await rmdir(output.host)
    throw error
  }
}

async function pump(
  stream: ReadableStream<Uint8Array>,
  write: (chunk: Uint8Array) => void,
): Promise<void> {
  for await (const chunk of stream) {
    write(chunk)
  }
}

/** Passes every byte to stdout and calls `onLine` for each complete line. */
function lines(onLine: (line: string) => void): (chunk: Uint8Array) => void {
  const decoder = new TextDecoder()
  let pending = ''
  return (chunk) => {
    process.stdout.write(chunk)
    pending += decoder.decode(chunk, { stream: true })
    let newline = pending.indexOf('\n')
    while (newline !== -1) {
      onLine(pending.slice(0, newline))
      pending = pending.slice(newline + 1)
      newline = pending.indexOf('\n')
    }
  }
}

/** The target index of a batch `done` event, or null for any other line. */
function parseLine(line: string): unknown {
  try {
    const value: unknown = JSON.parse(line)
    return value
  } catch {
    return null
  }
}

function doneIndex(line: string): number | null {
  const event = parseLine(line)
  if (typeof event !== 'object' || event === null) {
    return null
  }
  const map: ReadonlyMap<string, unknown> = new Map(Object.entries(event))
  const index = map.get('index')
  return map.get('event') === 'done' && typeof index === 'number' ? index : null
}

function exitStatus(end: PtyEnd): number {
  if (end.type === 'exit') {
    return end.code
  }
  return end.type === 'signal' ? 128 + end.signal : 1
}

/** Runs the engine with output streamed as it arrives; returns its exit status. */
async function runEngine(vm: WorkerKernel, task: VmTask, signal: AbortSignal): Promise<number> {
  const env = new Map([['BOMSCAN_FLUSH_CACHE', '1']])
  for (const name of FORWARDED) {
    const value = process.env[name]
    if (value !== undefined) {
      env.set(name, value)
    }
  }
  const engine: Subprocess = await vm.spawn(GUEST.engine, task.job.args, {
    cwd: '/scratch',
    env: Object.fromEntries(env),
    pty: false,
    user: 'user',
  })
  const terminate = (): void => {
    engine.kill('SIGTERM')
  }
  signal.addEventListener('abort', terminate, { once: true })
  if (signal.aborted) {
    terminate()
  }
  // Each publish settles to its error, so a failure waits for the engine instead of going unhandled.
  const publishing: Promise<Error | null>[] = []
  const settle = async (output: StagedOutput): Promise<Error | null> => {
    try {
      await publish(vm, output)
      return null
    } catch (error) {
      return error instanceof Error ? error : new Error(String(error))
    }
  }
  const onLine = (line: string): void => {
    const index = doneIndex(line)
    const output = index === null ? undefined : task.outputs[index]
    if (task.job.command === 'build-batch' && output !== undefined) {
      publishing.push(settle(output))
    }
  }
  const streamed = Promise.all([
    pump(engine.stdout, lines(onLine)),
    pump(engine.stderr, (chunk) => {
      process.stderr.write(chunk)
    }),
  ])
  await streamed
  const status = exitStatus(await engine.ended)
  signal.removeEventListener('abort', terminate)
  const failure = (await Promise.all(publishing)).find((error) => error !== null)
  if (failure !== undefined) {
    throw failure
  }
  const [only] = task.outputs
  if (status === 0 && task.job.command === 'build' && only !== undefined) {
    await publish(vm, only)
  }
  return status
}

/** Powers the guest off, within one deadline for the whole sequence, else stops it. */
async function shutDown(vm: WorkerKernel): Promise<void> {
  const powerOff = async (): Promise<boolean> => {
    try {
      await vm.exec('sh', ['-c', 'sync; umount /scratch 2>/dev/null; sync; poweroff'], {
        user: 'root',
      })
    } catch {
      // poweroff ends the session before it answers, and a guest that is gone answers nothing.
    }
    await vm.exited
    return true
  }
  const clean = await Promise.race([powerOff(), sleep(SHUTDOWN_TIMEOUT, false)])
  if (!clean) {
    await Promise.race([
      vm.stop({ reason: 'the guest did not shut down in time' }),
      sleep(STOP_TIMEOUT),
    ])
  }
}

/** Read through a call, so the check isn't narrowed by an earlier one. */
function cancelled(signal: AbortSignal): boolean {
  return signal.aborted
}

async function runTask(task: VmTask, signal: AbortSignal): Promise<number> {
  const distro = await verifiedBoot(task.settings.state)
  if (task.job.manifest !== undefined) {
    await writeFile(join(task.runDirectory, 'manifest.json'), task.job.manifest, { mode: 0o600 })
  }
  if (signal.aborted) {
    return CANCELLED
  }
  const vm = await createKernel({
    cpus: task.settings.cpus,
    disks: [
      ...(task.scratch === null ? [] : [{ kind: 'file' as const, path: task.scratch }]),
      { kind: 'file', path: task.setupImage },
    ],
    distro,
    memoryMiB: task.settings.memoryMiB,
    mounts: Object.fromEntries(mounts(task)),
    net: { backend: { kind: 'direct' }, kind: 'net' },
    worker: true,
  })
  const stopBoot = (): void => {
    void vm.stop({ reason: 'cancelled' })
  }
  try {
    signal.addEventListener('abort', stopBoot, { once: true })
    signal.throwIfAborted()
    const changed = await setUp(vm)
    await placeTools(vm, task, changed)
    if (task.job.command === 'check-namespaces') {
      return 0
    }
    await mountScratch(vm, task.settings.scratchBytes)
    signal.throwIfAborted()
    signal.removeEventListener('abort', stopBoot)
    return await runEngine(vm, task, signal)
  } catch (error) {
    // A cancelled boot or setup fails with whatever the stopped guest answered.
    if (cancelled(signal)) {
      return CANCELLED
    }
    throw error
  } finally {
    signal.removeEventListener('abort', stopBoot)
    await shutDown(vm)
  }
}

/** The VM process's entry: one task from the supervisor, then exit with the engine's status. */
function serve(): void {
  const controller = new AbortController()
  process.on('message', (message) => {
    if (message === 'stop') {
      controller.abort()
    }
  })
  process.on('SIGTERM', () => {
    controller.abort()
  })
  // The supervisor is gone, and with it everything the outputs would be published to.
  process.on('disconnect', () => {
    controller.abort()
    setTimeout(() => process.exit(1), SHUTDOWN_TIMEOUT).unref()
  })
  process.once('message', (task: VmTask) => {
    void (async (): Promise<void> => {
      try {
        process.exit(await runTask(task, controller.signal))
      } catch (error) {
        log(error instanceof Error ? error.message : String(error))
        process.exit(error instanceof GuestError ? 1 : 2)
      }
    })()
  })
}

export { PLACE_TOOL, serve }
export type { VmTask }
