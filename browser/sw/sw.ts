// SPDX-License-Identifier: MIT
// Adapted from unkernel's web/public/vm-sw.js at 3ef745b6d1bbe3c0af1f96cb0ed5591bf7ea2d56:
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>. See browser/NOTICE.md.
// Workers started by an isolated dashboard must have a matching embedder
// policy, including compiler workers created by the build worker itself.
declare const self: ServiceWorkerGlobalScope

const DASHBOARD = new URL('demo.html', self.registration.scope).pathname
const OK = 200

async function isolated(request: Request): Promise<Response> {
  const response = await fetch(request)
  if (response.type === 'opaqueredirect' || response.status !== OK) {
    return response
  }
  const headers = new Headers(response.headers)
  headers.set('cross-origin-opener-policy', 'same-origin')
  headers.set('cross-origin-embedder-policy', 'require-corp')
  headers.set('cross-origin-resource-policy', 'same-origin')
  return new Response(response.body, {
    headers,
    status: response.status,
    statusText: response.statusText,
  })
}

self.addEventListener('install', () => {
  void self.skipWaiting()
})

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim())
})

self.addEventListener('fetch', (event) => {
  const { request } = event
  const url = new URL(request.url)
  if (url.origin !== location.origin) {
    return
  }
  if (
    (request.mode === 'navigate' && url.pathname === DASHBOARD) ||
    (request.destination === 'worker' && url.href.startsWith(self.registration.scope))
  ) {
    event.respondWith(isolated(request))
  }
})
