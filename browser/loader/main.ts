/** Loaded on demand by the dashboard. Only the API runs in the Linux guest. */
import { checkSupport, createKernel, isMobile } from 'unkernel/web'
import type { Subprocess, WorkerKernel } from 'unkernel/web'

import { retryKey } from '../../shared/browser-engine.ts'
import type { GuestSession, GuestProgress, GuestNetwork } from '../../shared/browser-engine.ts'
import {
  GuestError,
  buildDisk,
  checkDataMount,
  installApp,
  installBun,
  installedVersion,
  prepareEngine,
  startServer,
  waitForServer,
} from './guest.ts'
import { guestRequest } from './relay.ts'
import { connectTailnet, networkSpec } from './tailscale.ts'

/** What the build pins; scripts/build.ts defines it. */
interface BuildInfo {
  readonly sdk: string
  readonly kernel: { readonly path: string; readonly sha256: string }
  readonly distro: { readonly path: string; readonly image: string; readonly sha256: string }
  readonly bun: { readonly version: string; readonly url: string; readonly sha256: string }
  readonly bundle: { readonly path: string; readonly sha256: string; readonly version: string }
}

declare const BOMSCAN_BUILD: BuildInfo

const LOCK = 'bomscan-data-disk'
const CONTROL_TIMEOUT_MS = 10_000
/** CPUs at most, as unkernel's own page boots: phones run out of memory and heat up sooner. */
const MAX_CPUS = { desktop: 4, phone: 2 } as const
const DESKTOP_MEMORY_MIB = 3584
const POWER_OFF_MS = 8000

async function controlled(): Promise<boolean> {
  if (navigator.serviceWorker.controller !== null) {
    return true
  }
  const changed = Promise.withResolvers<boolean>()
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    changed.resolve(true)
  })
  setTimeout(() => {
    changed.resolve(navigator.serviceWorker.controller !== null)
  }, CONTROL_TIMEOUT_MS)
  return await changed.promise
}

/**
 * Registers the service worker and waits until it controls this page. A page loaded before that
 * isn't isolated: it reloads once, and the worker answers the reload with the isolation headers.
 */
async function isolate(network: GuestNetwork, resume: boolean): Promise<void> {
  await navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' })
  if (!(await controlled())) {
    throw new GuestError('The service worker could not take control of this tab. Reload and retry.')
  }
  if (crossOriginIsolated) {
    return
  }
  if (resume) {
    throw new GuestError(
      'This browser did not apply isolation headers. Public scans are still available.',
    )
  }
  sessionStorage.setItem(retryKey, network.kind === 'tailscale' ? 'tailscale' : network.endpoint)
  location.reload()
  await new Promise<never>(() => {
    // Navigation replaces this page. Only the next page load resumes this explicit request.
  })
}

/** Takes the disk lock if no other tab holds it; returns its release, or null. */
async function takeLock(): Promise<(() => void) | null> {
  const held = Promise.withResolvers<boolean>()
  const release = Promise.withResolvers<boolean>()
  // A denied lock request rejects before running the callback. Race that
  // failure against acquisition without waiting for the disk to be released.
  const lifetime = navigator.locks.request(LOCK, { ifAvailable: true }, async (lock) => {
    held.resolve(lock !== null)
    if (lock !== null) {
      await release.promise
    }
    return false
  })
  return (await Promise.race([held.promise, lifetime]))
    ? () => {
        release.resolve(true)
      }
    : null
}

function hex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/** The guest bundle from this origin, after checking it against the build's SHA-256. */
async function fetchBundle(info: BuildInfo): Promise<Uint8Array> {
  const response = await fetch(info.bundle.path)
  if (!response.ok) {
    throw new GuestError(`Loading ${info.bundle.path} failed with ${String(response.status)}.`)
  }
  const bytes = await response.arrayBuffer()
  const digest = hex(await crypto.subtle.digest('SHA-256', bytes))
  if (digest !== info.bundle.sha256) {
    throw new GuestError(
      `${info.bundle.path} has SHA-256 ${digest}, not the one this page expects.`,
    )
  }
  return new Uint8Array(bytes)
}

/** Syncs and powers off the guest, else stops it, before the disk lock is released. */
async function shutDown(vm: WorkerKernel, release: () => void): Promise<void> {
  const powerOff = async (): Promise<boolean> => {
    try {
      await vm.exec('sh', ['-c', 'sync; poweroff'], { user: 'root' })
    } catch {
      // poweroff ends the session before it answers.
    }
    await vm.exited
    return true
  }
  const timedOut = new Promise<boolean>((resolve) => {
    setTimeout(() => {
      resolve(false)
    }, POWER_OFF_MS)
  })
  try {
    await vm.sync().catch(() => false)
    if (!(await Promise.race([powerOff(), timedOut]))) {
      await vm.stop({ reason: 'the guest did not power off in time' })
    }
  } finally {
    release()
  }
}

async function boot(
  info: BuildInfo,
  release: () => void,
  network: GuestNetwork,
  ui: GuestProgress,
): Promise<GuestSession> {
  ui.step('Booting Debian')
  const mobile = isMobile()
  const vm = await createKernel({
    cpus: Math.max(
      1,
      Math.min(mobile ? MAX_CPUS.phone : MAX_CPUS.desktop, navigator.hardwareConcurrency),
    ),
    disks: [
      { backend: 'opfs', kind: 'data', template: 'bundled' },
      { backend: 'opfs', kind: 'data', name: 'bomscan-builds', template: buildDisk() },
    ],
    distro: { kind: 'http', url: new URL(info.distro.path, location.href).href },
    kernel: new URL(info.kernel.path, location.href).href,
    // Keep phones on the SDK's device budget. The desktop guest also runs build tools.
    ...(mobile ? {} : { memoryMiB: DESKTOP_MEMORY_MIB }),
    net: networkSpec(network),
    ...(network.kind === 'tailscale'
      ? {
          log: () => {
            // Keep authentication data out of the console.
          },
        }
      : {}),
    onDiskError: (index, error) => {
      if (error instanceof Error && error.name === 'QuotaExceededError') {
        ui.warn(
          'This browser ran out of storage. The scan may be incomplete. Free space or use a regular browser window, then reload and refresh.',
        )
        return
      }
      ui.warn(
        `Saving to browser storage failed (disk ${String(index)}: ${error instanceof Error ? error.message : String(error)}). Changes since then may not be saved.`,
      )
    },
    onProgress: (progress) => {
      ui.detail(progress.stage)
    },
    worker: true,
  })
  let detach: (() => void) | undefined
  let stopped: Promise<void> | undefined
  const stop = async (): Promise<void> => {
    detach?.()
    stopped ??= shutDown(vm, release)
    await stopped
  }
  const disk = vm.disks.find((state) => state.index === 0)
  if (disk?.persistent !== true || disk.backend !== 'opfs') {
    const skipped = vm.skippedDisks.find((state) => state.index === 0)?.reason
    await stop()
    throw new GuestError(
      disk?.notice ?? skipped ?? 'The Linux engine requires persistent browser storage.',
    )
  }
  try {
    if (network.kind === 'tailscale') {
      if (!vm.tailscale) {
        throw new GuestError('This Linux guest could not start its Tailscale client.')
      }
      ui.step('Connecting to Tailscale')
      const connection = connectTailnet(vm.tailscale, ui)
      detach = connection.dispose
      await connection.ready
      ui.step('Opening browser storage')
    }
    await checkDataMount(vm, ui.log)
    const installed = await installedVersion(vm, ui.log)
    if (installed === info.bundle.version) {
      ui.step('Opening the build cache')
      await prepareEngine(vm, ui.log)
    } else {
      ui.step(installed === '' ? 'Installing bomscan and build tools' : 'Updating bomscan')
      const setupApp = async (): Promise<void> => {
        const [bundle] = await Promise.all([fetchBundle(info), installBun(vm, info, ui.log)])
        await installApp(vm, info, bundle, ui.log)
      }
      await Promise.all([prepareEngine(vm, ui.log), setupApp()])
      ui.log(`setup complete: ${info.bundle.version}`)
    }
    if (!(await vm.sync())) {
      throw new GuestError('The browser storage did not confirm that the setup was saved.')
    }
    ui.step('Starting bomscan')
    const server: Subprocess = await startServer(vm, info, ui.log)
    await waitForServer(vm, server)
    const monitor = async (): Promise<void> => {
      const end = await server.ended
      if (stopped === undefined) {
        ui.fail(`The Linux engine stopped (${JSON.stringify(end)}).`)
        await stop()
      }
    }
    void monitor()
    return {
      network,
      request: async (path, init) => {
        const mapped = guestRequest(path, init)
        return await vm.fetch(mapped.url, mapped.init)
      },
      stop,
    }
  } catch (error) {
    await stop()
    throw error
  }
}

/** @public Loaded dynamically by src/composables/relay.ts from the built loader.js bundle. */
export async function startGuest(
  network: GuestNetwork,
  ui: GuestProgress,
  resume: boolean,
): Promise<GuestSession> {
  ui.step('Checking browser support')
  const support = await checkSupport()
  if (!support.ok) {
    throw new GuestError(support.problems.join(' '))
  }
  ui.step('Preparing the browser')
  await isolate(network, resume)
  ui.step('Opening browser storage')
  const release = await takeLock()
  if (!release) {
    throw new GuestError('The Linux engine is open in another tab. Close it and retry.')
  }
  try {
    return await boot(BOMSCAN_BUILD, release, network, ui)
  } catch (error) {
    release()
    throw error
  }
}
