// SPDX-License-Identifier: MIT
// Adapted from unkernel's web/src/preview.ts at 3ef745b6d1bbe3c0af1f96cb0ed5591bf7ea2d56:
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>. See browser/NOTICE.md.
const origin = 'http://localhost:3000'

/** Only the local dashboard calls this function. Send JSON directly to the
 * guest without forwarding any of the host page's headers or credentials. */
export function guestRequest(path: string, init: RequestInit): { url: string; init: RequestInit } {
  const url = new URL(path, origin)
  if (url.origin !== origin || !url.pathname.startsWith('/api/') || !path.startsWith('/api/')) {
    throw new Error('Expected a local bomscan API path.')
  }
  const headers = new Headers({ accept: 'application/json', 'accept-encoding': 'identity' })
  if (init.method !== undefined && init.method !== 'GET' && init.method !== 'HEAD') {
    headers.set('origin', origin)
    headers.set('content-type', 'application/json')
  }
  return { url: url.href, init: { ...init, headers, redirect: 'manual' } }
}
