import { sha256 } from './inputs.ts'

export interface RuntimeDownload {
  readonly url: string
  readonly path: string
  readonly executable?: boolean
}

const HOSTNAME = /^(?:[a-z\d-]+\.)+[a-z]{2,}$/u
const LOCAL = /\.(?:localhost|local|internal|lan|home|arpa|onion)$/u
const ABSOLUTE = /^\/[a-zA-Z0-9_./+-]+$/u
const LIMIT = 192 * 1024 ** 2
const MAX_DOWNLOADS = 16

const FETCH_OPTIONS = {
  targetAddressSpace: 'public',
  credentials: 'omit',
  redirect: 'error',
  cache: 'no-store',
  referrerPolicy: 'no-referrer',
  mode: 'cors',
} satisfies RequestInit & { targetAddressSpace: 'public' }

type PublicFetchOptions = typeof FETCH_OPTIONS & { signal: AbortSignal }

export function validateRuntimeDownloadURL(value: string): string {
  const parsed = URL.parse(value)
  if (
    !parsed ||
    value.length > 2048 ||
    parsed.href.length > 2048 ||
    parsed.protocol !== 'https:' ||
    parsed.username ||
    parsed.password ||
    parsed.port ||
    value.includes('?') ||
    value.includes('#') ||
    parsed.search ||
    parsed.hash ||
    !HOSTNAME.test(parsed.hostname) ||
    LOCAL.test(parsed.hostname) ||
    (typeof location !== 'undefined' && parsed.origin === location.origin)
  ) {
    throw new Error(
      'Expected a public HTTPS runtime download URL without credentials, queries or fragments.',
    )
  }
  return parsed.href
}

export function validateRuntimeDownloadPath(dest: string): string {
  if (
    !ABSOLUTE.test(dest) ||
    dest
      .split('/')
      .some((part, index) => (index > 0 && part === '') || part === '.' || part === '..')
  ) {
    throw new Error(`Invalid runtime download destination: ${dest}.`)
  }
  return dest
}

async function readPublicRuntimeFile(url: string, init: PublicFetchOptions) {
  const request = new Request(url, init)
  if (!('targetAddressSpace' in request) || request.targetAddressSpace !== 'public') {
    throw new Error('This browser cannot restrict runtime downloads to public addresses.')
  }
  try {
    return await fetch(url, init)
  } catch (error) {
    throw new Error('Could not read the public runtime file. Check browser access and redirects.', {
      cause: error,
    })
  }
}

/**
 * Fetch Dockerfile-declared runtime binaries/files after explicit user approval
 * for every URL, enforcing public-address CORS fetches and a 192 MiB total cap.
 */
export async function downloadRuntimeFiles(
  downloads: readonly RuntimeDownload[],
  approve: (url: string) => Promise<boolean>,
  log: (message: string) => void,
  read = readPublicRuntimeFile,
): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  if (downloads.length > MAX_DOWNLOADS) {
    throw new Error(`Runtime downloads are limited to ${String(MAX_DOWNLOADS)} files.`)
  }
  const results = new Map<string, Uint8Array<ArrayBuffer>>()
  let total = 0
  for (const entry of downloads) {
    const url = validateRuntimeDownloadURL(entry.url)
    const dest = validateRuntimeDownloadPath(entry.path)
    if (results.has(dest)) {
      throw new Error(`Duplicate runtime download destination: ${dest}.`)
    }
    // oxlint-disable-next-line no-await-in-loop -- request user approval and bound downloads sequentially.
    if (!(await approve(url))) {
      log(`Denied runtime download · ${url}`)
      throw new Error('Runtime file download denied.')
    }
    log(`Downloading runtime file · ${url}`)
    // oxlint-disable-next-line no-await-in-loop -- stream and bound each file sequentially.
    const response = await read(url, { ...FETCH_OPTIONS, signal: AbortSignal.timeout(120_000) })
    if (response.status !== 200 || !response.body) {
      throw new Error(`Runtime file download failed with HTTP ${String(response.status)}.`)
    }
    const chunks: Uint8Array<ArrayBuffer>[] = []
    // oxlint-disable-next-line no-await-in-loop -- enforce cumulative byte limit during streaming.
    for await (const chunk of response.body) {
      total += chunk.length
      if (total > LIMIT) {
        throw new Error('Runtime file downloads exceed 192 MiB.')
      }
      chunks.push(chunk)
    }
    // oxlint-disable-next-line no-await-in-loop -- compute digest per downloaded artifact.
    const bytes = new Uint8Array(await new Blob(chunks).arrayBuffer())
    // oxlint-disable-next-line no-await-in-loop -- report verified SHA-256 for auditability.
    log(`${url} · sha256:${await sha256(bytes)}`)
    results.set(dest, bytes)
  }
  return results
}
