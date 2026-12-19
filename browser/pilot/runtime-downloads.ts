import { approvedFiles, publicURL } from './build-files.ts'

export interface RuntimeDownload {
  readonly url: string
  readonly path: string
  readonly executable?: boolean
}

const ABSOLUTE = /^\/[a-zA-Z0-9_./+-]+$/u
const MAX_DOWNLOADS = 16

export function validateRuntimeDownloadURL(value: string): string {
  const url = publicURL(value)
  if (url.includes('?')) {
    throw new Error('Expected a public HTTPS file URL without queries.')
  }
  return url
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

export async function downloadRuntimeFiles(
  downloads: readonly RuntimeDownload[],
  approve: (url: string) => Promise<boolean>,
  log: (message: string) => void,
  read?: Parameters<typeof approvedFiles>[3],
): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  if (downloads.length > MAX_DOWNLOADS) {
    throw new Error(`Runtime downloads are limited to ${String(MAX_DOWNLOADS)} files.`)
  }
  const paths = new Map<string, string>()
  for (const { path, url } of downloads) {
    const dest = validateRuntimeDownloadPath(path)
    if (paths.has(dest)) {
      throw new Error(`Duplicate runtime download destination: ${dest}.`)
    }
    paths.set(dest, validateRuntimeDownloadURL(url))
  }
  const load = approvedFiles((_, bytes) => bytes, approve, log, read)
  const results = new Map<string, Uint8Array<ArrayBuffer>>()
  for (const [path, url] of paths) {
    // oxlint-disable-next-line no-await-in-loop -- ask about one URL at a time.
    results.set(path, await load(url))
  }
  return results
}
