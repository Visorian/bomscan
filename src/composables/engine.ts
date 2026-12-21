import { computed, shallowRef } from 'vue'

import type { GuestSession, Tailnet } from '../../shared/browser-engine.ts'

// Pages renders the same Vue app as the server. Only a user-started Linux guest
// changes the API destination.
const pages = import.meta.env.MODE === 'pages'
const guest = shallowRef<GuestSession>()
const direct = computed(() => pages && guest.value === undefined)
const modeOpen = shallowRef(false)
const tailnet = shallowRef<Tailnet>()
const buildRunning = shallowRef(false)
const modeNames = { direct: 'Direct', build: 'Direct browser build', tailscale: 'Tailscale' }
const archiveSupported =
  pages &&
  typeof WebAssembly === 'object' &&
  typeof WebAssembly.instantiate === 'function' &&
  typeof Worker !== 'undefined'

const jspi =
  typeof WebAssembly === 'object' && 'Suspending' in WebAssembly && 'promising' in WebAssembly
const canBuild = archiveSupported && globalThis.isSecureContext
const buildMode = shallowRef(canBuild && new URLSearchParams(location.search).has('build'))

const mode = computed(() => {
  if (guest.value) {
    return 'tailscale'
  }
  return buildMode.value ? 'build' : 'direct'
})
const modeName = computed(() => modeNames[mode.value])
const routeUnavailable = computed(
  () => mode.value === 'tailscale' && tailnet.value?.state === 'unavailable',
)
const modeSummary = computed(() => {
  if (mode.value === 'build') {
    return 'Public Go, JavaScript, TypeScript, Python and Rust projects'
  }
  if (mode.value === 'direct') {
    return archiveSupported
      ? 'Public lockfiles, SBOMs and image archives'
      : 'Public lockfiles and SBOMs'
  }
  if (routeUnavailable.value) {
    return 'Exit node unavailable · Linux downloads blocked'
  }
  return 'Linux Wasm · Dockerfile builds and registry pulls'
})

function missingCapabilities(): string[] {
  const missing = []
  if (!globalThis.isSecureContext || !('serviceWorker' in navigator)) {
    missing.push('service workers over HTTPS')
  }
  if (!jspi) {
    missing.push('WebAssembly JSPI')
  }
  if (typeof Worker === 'undefined') {
    missing.push('web workers')
  }
  if (
    !('locks' in navigator) ||
    !('storage' in navigator) ||
    !('getDirectory' in navigator.storage)
  ) {
    missing.push('persistent browser storage and Web Locks')
  }
  if (typeof WebSocket === 'undefined') {
    missing.push('WebSockets')
  }
  return missing
}

const missing = pages ? missingCapabilities() : []
const canRunLinux = pages && missing.length === 0

export {
  mode,
  modeName,
  modeNames,
  modeSummary,
  routeUnavailable,
  tailnet,
  archiveSupported,
  buildMode,
  buildRunning,
  canBuild,
  jspi,
  canRunLinux,
  direct,
  guest,
  missing,
  pages,
  modeOpen,
}
