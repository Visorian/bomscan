import { shallowRef } from 'vue'

// Pages renders the same Vue app as the server, but every scan runs in the tab.
const pages = import.meta.env.MODE === 'pages'
const archiveSupported =
  pages &&
  typeof WebAssembly === 'object' &&
  typeof WebAssembly.instantiate === 'function' &&
  typeof Worker !== 'undefined'
const jspi =
  typeof WebAssembly === 'object' && 'Suspending' in WebAssembly && 'promising' in WebAssembly
const canBuild = archiveSupported && globalThis.isSecureContext

/** How the next repository is scanned: from its lockfiles, or by building it in this tab. */
const buildMode = shallowRef(canBuild && new URLSearchParams(location.search).has('build'))

/** Keeps the choice in the address, so a reload or a shared link starts with it. */
function chooseMode(build: boolean): void {
  buildMode.value = build
  const url = new URL(location.href)
  if (build) {
    url.searchParams.set('build', '')
  } else {
    url.searchParams.delete('build')
  }
  history.replaceState(history.state, '', url)
}

export { archiveSupported, buildMode, canBuild, chooseMode, jspi, pages }
