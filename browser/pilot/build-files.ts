import type { MemoryFs } from 'unkernel/web'

import { sha256 } from './inputs.ts'

const hostname = /^(?:[a-z\d-]+\.)+[a-z]{2,}$/u
const local = /\.(?:localhost|local|internal|lan|home|arpa|onion)$/u
const fontStylesheet =
  /^https:\/\/fonts\.googleapis\.com\/css2\?family=[\w+.:,@;-]+&display=(?:auto|block|swap|fallback|optional)$/u
const limit = 192 * 1024 ** 2

// Only this worker constructs the request. The guest supplies a URL, never
// request options, headers, an output path or an executable command.
export function publicURL(value: string): string {
  const url = URL.parse(value)
  if (
    !url ||
    value.length > 2048 ||
    url.href.length > 2048 ||
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.port ||
    (url.href.includes('?') && !fontStylesheet.test(url.href)) ||
    url.href.includes('#') ||
    !hostname.test(url.hostname) ||
    local.test(url.hostname) ||
    (typeof location !== 'undefined' && url.origin === location.origin)
  ) {
    throw new Error(
      'Expected a public HTTPS file URL without credentials, unsupported queries or fragments.',
    )
  }
  return url.href
}

const options = {
  targetAddressSpace: 'public',
  credentials: 'omit',
  redirect: 'error',
  cache: 'no-store',
  referrerPolicy: 'no-referrer',
  mode: 'cors',
} satisfies RequestInit & { targetAddressSpace: 'public' }

type FileOptions = typeof options & { signal: AbortSignal }

async function readPublicFile(url: string, init: FileOptions) {
  const request = new Request(url, init)
  if (!('targetAddressSpace' in request) || request.targetAddressSpace !== 'public') {
    throw new Error('This browser cannot restrict downloads to public addresses.')
  }
  // Chrome loses targetAddressSpace when fetch copies an existing Request.
  try {
    return await fetch(url, init)
  } catch (error) {
    throw new Error('Could not read the public file. Check browser access and redirects.', {
      cause: error,
    })
  }
}

// Guest scripts and Dockerfile downloads use the same approval, network
// and size restrictions. Each build owns its decisions and downloaded files.
export function approvedFiles<T>(
  save: (name: string, bytes: Uint8Array<ArrayBuffer>) => T,
  approve: (url: string) => Promise<boolean>,
  log: (message: string) => void,
  read = readPublicFile,
): (value: string) => Promise<T> {
  const files = new Map<string, Promise<T>>()
  let previous: Promise<T> | undefined
  let size = 0

  async function load(url: string, name: string, after: Promise<T> | undefined) {
    try {
      await after
    } catch {
      // Denying an optional file must not discard the next request.
    }
    if (size >= limit) {
      throw new Error('Build file downloads exceed 192 MiB.')
    }
    if (!(await approve(url))) {
      log(`Denied build file · ${url}`)
      throw new Error('Build file download denied.')
    }
    log(`Downloading build file · ${url}`)
    const response = await read(url, { ...options, signal: AbortSignal.timeout(120_000) })
    if (response.status !== 200 || !response.body) {
      throw new Error(`Build file download failed with HTTP ${String(response.status)}.`)
    }
    const chunks: Uint8Array<ArrayBuffer>[] = []
    for await (const chunk of response.body) {
      size += chunk.length
      if (size > limit) {
        throw new Error('Build file downloads exceed 192 MiB.')
      }
      chunks.push(chunk)
    }
    const bytes = new Uint8Array(await new Blob(chunks).arrayBuffer())
    log(`${url} · sha256:${await sha256(bytes)}`)
    return save(name, bytes)
  }

  return async (value) => {
    const url = publicURL(value)
    const existing = files.get(url)
    if (existing) {
      return await existing
    }
    if (files.size >= 32) {
      throw new Error('Build file downloads are limited to 32 URLs.')
    }
    const name = `file-${String(files.size)}`
    previous = load(url, name, previous)
    files.set(url, previous)
    return await previous
  }
}

export function buildFiles(
  inputs: MemoryFs,
  approve: (url: string) => Promise<boolean>,
  log: (message: string) => void,
  read = readPublicFile,
): (value: string) => Promise<string> {
  return approvedFiles(
    (name, bytes) => {
      inputs.writeFile(name, bytes)
      return `/archives/${name}`
    },
    approve,
    log,
    read,
  )
}

// Bun loads this module inside the offline guest. Use a child process with
// literal arguments so URLs never pass through the shell.
export const preload = `
import { EventEmitter } from 'node:events'
import { createReadStream } from 'node:fs'

// Patch the CommonJS object before Bun snapshots the named ES module exports.
const https = require('node:https')

async function file(url) {
  const child = Bun.spawn(['/run/kw/bin/bomscan-get', String(url)], {
    stdin: 'ignore', stdout: 'pipe', stderr: 'pipe'
  })
  const [code, path, error] = await Promise.all([
    child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()
  ])
  if (code !== 0) throw new Error(error.trim() || 'Build file unavailable.')
  return path
}

https.get = (url, options, callback) => {
  const request = new EventEmitter()
  if (typeof options === 'function') {
    callback = options
    options = undefined
  }
  if (callback) request.on('response', callback)
  async function get() {
    if (options && Object.keys(options).some(key => key !== 'timeout')) {
      throw new Error('Only plain HTTPS file downloads are supported.')
    }
    const response = createReadStream(await file(url))
    response.statusCode = 200
    response.headers = {}
    request.emit('response', response)
  }
  get().catch(error => request.emit('error', error))
  return request
}

const fetch = globalThis.fetch
globalThis.fetch = async (input, init) => {
  if (!String(input?.url ?? input).startsWith('https:')) return fetch(input, init)
  const request = new Request(input, init)
  if (request.method !== 'GET' || !request.headers.entries().next().done) {
    throw new Error('Only plain HTTPS file downloads are supported.')
  }
  return new Response(Bun.file(await file(request.url)))
}
`
