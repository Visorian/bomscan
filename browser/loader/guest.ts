/*
 * The persistent data disk keeps the server and its data in the guest user's home.
 * Bun lives in ~/.local/bin, the app in ~/bomscan/app and bomscan's data in
 * ~/bomscan/data. Checkouts and the engine cache live on a separate disk at /scratch.
 */
import { encodeKwsparse } from 'unkernel/web'
import type { Subprocess, WorkerKernel } from 'unkernel/web'

// A public OAuth app identifier. Device authorization never requires a client secret.
declare const BOMSCAN_GITHUB_CLIENT_ID: string

const HOME = '/home/user'
const BUN = `${HOME}/.local/bin/bun`
const APP = `${HOME}/bomscan/app`
const DATA = `${HOME}/bomscan/data`
/** Holds the bundle version whose setup completed. */
const MARKER = `${HOME}/bomscan/setup`
const BUILD_BYTES = 32 * 1024 ** 3
const BLOCK_BYTES = 4096
const SUPERBLOCK = 1024
const NEW_DISK = 'bomscan-empty-build-disk'
const PORT = 3000
const HEALTH = `http://localhost:${String(PORT)}/api/health`
const READY_POLL_MS = 250
const LAST_LINES = 8

/** What the build pins for the guest. */
interface GuestPins {
  readonly bun: { readonly version: string; readonly url: string; readonly sha256: string }
  readonly bundle: { readonly version: string }
}

interface EngineGuest {
  readonly sdk: string
  readonly kernel: { readonly sha256: string }
  readonly distro: { readonly image: string; readonly sha256: string }
}

/** Lines of guest output, as they arrive. */
type Log = (line: string) => void

class GuestError extends Error {
  public constructor(message: string) {
    super(message)
    this.name = 'GuestError'
  }
}

function quote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`
}

/** Calls `log` with each complete line of `stream`, and returns the last few. */
async function readLines(stream: ReadableStream<Uint8Array>, log: Log): Promise<string[]> {
  const last: string[] = []
  let pending = ''
  const take = (line: string): void => {
    log(line)
    last.push(line)
    if (last.length > LAST_LINES) {
      last.shift()
    }
  }
  const decoder = new TextDecoder()
  await stream.pipeTo(
    new WritableStream<Uint8Array>({
      close: () => {
        pending += decoder.decode()
        if (pending !== '') {
          take(pending)
        }
      },
      write: (chunk) => {
        const lines = (pending + decoder.decode(chunk, { stream: true })).split('\n')
        pending = lines.pop() ?? ''
        for (const line of lines) {
          take(line)
        }
      },
    }),
  )
  return last
}

/** Runs a shell script as the guest user, with `input` on stdin; fails with its last output. */
async function run(
  vm: WorkerKernel,
  what: string,
  script: string,
  log: Log,
  input?: Uint8Array,
  user: 'user' | 'root' = 'user',
): Promise<string> {
  const child = await vm.spawn('sh', ['-ec', script], { pty: false, user })
  const writer = child.stdin.getWriter()
  const feeding = (async (): Promise<void> => {
    if (input !== undefined) {
      await writer.write(input)
    }
    await writer.close()
  })()
  const [out, err] = await Promise.all([
    readLines(child.stdout, log),
    readLines(child.stderr, log),
    feeding,
  ])
  const end = await child.ended
  if (end.type !== 'exit' || end.code !== 0) {
    const detail = [...out, ...err].slice(-LAST_LINES).join('\n')
    throw new GuestError(`${what} failed${detail === '' ? '' : `:\n${detail}`}`)
  }
  return out.join('\n')
}

/** Fails unless the persistent disk is mounted at /data, where the root overlay keeps its changes. */
async function checkDataMount(vm: WorkerKernel, log: Log): Promise<void> {
  const mount = await run(vm, 'Checking /data', 'findmnt -no SOURCE /data || true', log)
  if (mount.trim() === '') {
    throw new GuestError(
      'The browser storage is attached but not mounted at /data, so setup would not be saved.',
    )
  }
}

/**
 * A sparse disk for engine layers, checkouts and temporary files. Mark a blank disk
 * where ext4 will write its superblock. An interrupted package install can then be
 * retried without ever treating an unmountable filesystem as a blank disk.
 */
function buildDisk(): Uint8Array {
  const block = new Uint8Array(BLOCK_BYTES)
  block.set(new TextEncoder().encode(NEW_DISK), SUPERBLOCK)
  return encodeKwsparse({ blockSize: BLOCK_BYTES, blocks: [[0, block]], size: BUILD_BYTES })
}

/** Only the guest's package installation and disk mount run as root. */
async function prepareEngine(vm: WorkerKernel, log: Log): Promise<void> {
  const disk = vm.disks.find((state) => state.index === 1)
  if (disk?.persistent !== true || disk.backend !== 'opfs' || disk.size !== BUILD_BYTES) {
    throw new GuestError('The persistent browser build disk is unavailable or has the wrong size.')
  }
  await run(
    vm,
    'Preparing the build tools and cache',
    `[ "$(blockdev --getsize64 /dev/wdc)" = ${String(BUILD_BYTES)} ] || exit 1
if [ ! -f /var/lib/bomscan-build-tools ]; then
  export DEBIAN_FRONTEND=noninteractive
  dpkg --configure -a
  apt-get -o Acquire::Languages=none -o Acquire::Retries=3 update -qq
  # Apt otherwise upgrades the guest's account tools alongside uidmap.
  apt-get install -y -qq --no-install-recommends --no-upgrade --no-remove uidmap git e2fsprogs \\
    $(dpkg-query -W -f='\${Package}=\${Version}\\n' passwd login.defs)
  apt-get clean
  grep -q '^user:' /etc/subuid || echo user:100000:65536 >> /etc/subuid
  grep -q '^user:' /etc/subgid || echo user:100000:65536 >> /etc/subgid
  touch /var/lib/bomscan-build-tools
fi
if [ "$(dd if=/dev/wdc bs=1 skip=${String(SUPERBLOCK)} count=${String(NEW_DISK.length)} status=none)" = ${quote(NEW_DISK)} ]; then
  mkfs.ext4 -q -F -m 0 -E nodiscard,lazy_itable_init=1,lazy_journal_init=1 /dev/wdc
fi
mkdir -p /scratch
mount -t ext4 -o noatime,discard /dev/wdc /scratch
# We hold the tab lock. No checkout or partially published build can still be active.
# Never follow guest-user symlinks during cleanup as root.
for dir in /scratch/cache/snapshots /scratch/cache/bases /scratch/cache/oci /scratch/cache/oci/blobs /scratch/cache/oci/blobs/*; do
  if [ -L "$dir" ]; then echo "Unexpected symlink in build cache: $dir" >&2; exit 1; fi
done
rm -rf /scratch/tmp /scratch/cache/work /scratch/cache/snapshots/pending-* /scratch/cache/bases/base-* /scratch/cache/oci/blobs/*/.download-*
install -d -m 0700 -o user -g user /scratch/cache /scratch/tmp`,
    log,
    undefined,
    'root',
  )
}

/** The bundle version whose setup completed on this disk, or an empty string. */
async function installedVersion(vm: WorkerKernel, log: Log): Promise<string> {
  return (await run(vm, 'Reading the setup state', `cat ${MARKER} 2>/dev/null || true`, log)).trim()
}

/** Installs the pinned Bun unless it is there already, after checking the download's SHA-256. */
async function installBun(vm: WorkerKernel, pins: GuestPins, log: Log): Promise<void> {
  const { sha256, url, version } = pins.bun
  await run(
    vm,
    `Installing Bun ${version}`,
    `[ "$(${BUN} --version 2>/dev/null)" = ${quote(version)} ] && exit 0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/bun.zip" ${quote(url)}
echo ${quote(`${sha256}  `)}"$work/bun.zip" | sha256sum -c --quiet -
unzip -q "$work/bun.zip" -d "$work"
mkdir -p ${HOME}/.local/bin
install -m 0755 "$work"/bun-linux-aarch64/bun ${BUN}.new
mv ${BUN}.new ${BUN}
${BUN} --version`,
    log,
  )
}

/**
 * Unpacks the bundle (a compressed tar of the app, client and arm64 engine) into
 * a new app directory, installs its production dependencies, swaps it in for the old one and then
 * records the version. The data directory stays as it is.
 */
async function installApp(
  vm: WorkerKernel,
  pins: GuestPins,
  bundle: Uint8Array,
  log: Log,
): Promise<void> {
  await run(
    vm,
    'Installing bomscan',
    `rm -rf ${APP}.new
mkdir -p ${APP}.new ${DATA}
tar -xzf - -C ${APP}.new
cd ${APP}.new
chmod 755 engine/bin/bomscan-engine
${BUN} install --frozen-lockfile --production
rm -rf ${APP}
mv ${APP}.new ${APP}
printf '%s\\n' ${quote(pins.bundle.version)} > ${MARKER}
sync`,
    log,
    bundle,
  )
}

/** Passes a long-running program's output to `log` until it ends. */
async function drain(stream: ReadableStream<Uint8Array>, log: Log): Promise<void> {
  try {
    await readLines(stream, log)
  } catch {
    // The session ended; what it said is in the log.
  }
}

/** Starts bomscan's server; its output goes to `log` until it exits. */
async function startServer(vm: WorkerKernel, guest: EngineGuest, log: Log): Promise<Subprocess> {
  const server = await vm.spawn(BUN, ['server/index.ts', '--production'], {
    cwd: APP,
    env: {
      BOMSCAN_BROWSER_BUILD: '1',
      BOMSCAN_GITHUB_CLIENT_ID,
      BOMSCAN_BROWSER_GUEST: JSON.stringify({
        distro: { image: guest.distro.image, sha256: guest.distro.sha256 },
        kernel: { sha256: guest.kernel.sha256 },
        name: 'unkernel',
        sdk: { version: guest.sdk },
      }),
      BOMSCAN_CACHE_DIR: '/scratch/cache',
      BOMSCAN_DATA_DIR: DATA,
      BOMSCAN_FLUSH_CACHE: '1',
      BOMSCAN_SYFT_PATH: '',
      PORT: String(PORT),
      TMPDIR: '/scratch/tmp',
    },
    pty: false,
    user: 'user',
  })
  void drain(server.stdout, log)
  void drain(server.stderr, log)
  return server
}

/** Resolves once the server answers its health check, or rejects when it exits first. */
async function waitForServer(vm: WorkerKernel, server: Subprocess): Promise<void> {
  let ended: string | null = null
  const watch = async (): Promise<void> => {
    ended = JSON.stringify(await server.ended)
  }
  void watch()
  const answered = async (): Promise<void> => {
    const response = await vm.fetch(HEALTH).catch(() => null)
    await response?.body?.cancel()
    if (response?.ok === true) {
      return
    }
    if (ended !== null) {
      throw new GuestError(`bomscan's server exited before it answered (${ended}).`)
    }
    await new Promise((resolve) => {
      setTimeout(resolve, READY_POLL_MS)
    })
    await answered()
  }
  await answered()
}

export {
  GuestError,
  buildDisk,
  checkDataMount,
  installApp,
  installBun,
  installedVersion,
  prepareEngine,
  startServer,
  waitForServer,
}
