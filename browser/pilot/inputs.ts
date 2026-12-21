export async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  return Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/** A cached Git blob must still match the tree fetched for this build. */
async function blobID(bytes: ArrayBuffer): Promise<string> {
  const header = new TextEncoder().encode(`blob ${String(bytes.byteLength)}\0`)
  const blob = new Uint8Array(header.length + bytes.byteLength)
  blob.set(header)
  blob.set(new Uint8Array(bytes), header.length)
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-1', blob))
  return Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

type Input = { url: string; sha512: string } | { url: string; blob: string; size?: number }

export function inputKey(pin: Input): string {
  const expected = 'blob' in pin ? pin.blob : pin.sha512
  return `${pin.url}?integrity=${encodeURIComponent(expected)}`
}

// Only GitLab's batched GraphQL POSTs need an application cache. Immutable
// GitHub and npm URLs already have the browser's evictable HTTP cache.
export const gitlabCache = 'bomscan-build-gitlab'
let opened: Promise<Cache | null> | undefined

export async function buildCache(): Promise<Cache | null> {
  if (typeof caches === 'undefined') {
    return null
  }
  opened ??= caches.open(gitlabCache)
  return await opened.catch(() => null)
}

/** Recheck both the content-addressed cache and fresh responses. */
export async function download(
  pin: Input,
  request?: () => Promise<Response>,
  signal?: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  signal?.throwIfAborted()
  const expected = 'blob' in pin ? pin.blob : pin.sha512
  const cache =
    'blob' in pin && new URL(pin.url).origin === 'https://gitlab.com' ? await buildCache() : null
  const key = cache ? inputKey(pin) : ''
  const hit = await cache?.match(key)
  signal?.throwIfAborted()
  let response = hit
  if (!response) {
    try {
      response = await (request?.() ??
        fetch(pin.url, {
          cache: 'force-cache',
          credentials: 'omit',
          redirect: 'error',
          referrerPolicy: 'no-referrer',
          signal: signal ?? null,
        }))
    } catch (error) {
      if (!(error instanceof TypeError)) {
        throw error
      }
      throw new Error(
        `Could not read ${new URL(pin.url).hostname}. Retry the build to reuse verified files from the browser cache.`,
        { cause: error },
      )
    }
  }
  if (response.status === 429) {
    throw new Error(
      `${new URL(pin.url).hostname} rate-limited the download (HTTP 429). Retry after the limit resets.`,
    )
  }
  if (!response.ok) {
    throw new Error(`Downloading ${pin.url} failed with HTTP ${String(response.status)}.`)
  }
  const bytes = await response.arrayBuffer()
  signal?.throwIfAborted()
  const actual =
    'blob' in pin
      ? await blobID(bytes)
      : btoa(String.fromCodePoint(...new Uint8Array(await crypto.subtle.digest('SHA-512', bytes))))
  if (actual !== expected || ('size' in pin && pin.size !== bytes.byteLength)) {
    await cache?.delete(key)
    throw new Error(`Integrity check failed for ${pin.url}.`)
  }
  if (!hit) {
    await cache?.put(key, new Response(bytes)).catch(() => null)
  }
  return new Uint8Array(bytes)
}
