import { fields, parse } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { PACKAGE, registryPin } from './javascript-npm.ts'
import type { PackagePin } from './javascript-npm.ts'

export const guestRegistry = 'http://npm.invalid'
const npm = 'https://registry.npmjs.org'
const mib = 1024 ** 2

// One registry per installation. The guest has no network backend. Only these
// virtual HTTP requests can ask the tab to read from the public npm registry.
export function runnerRegistry(
  log: (message: string) => void,
  read: (url: string, init: RequestInit) => Promise<Response> = fetch,
): (request: Request) => Promise<Response> {
  const pins = new Map<string, PackagePin>()
  let requests = 0
  let total = 0
  let verified = 0

  function account(size: number, bytes: number, limit = 64) {
    total += bytes
    if (size > limit * mib || total > 512 * mib) {
      throw new Error(
        'Runner registry inputs exceed 80 MiB per manifest, 64 MiB per package or 512 MiB total.',
      )
    }
  }

  async function get(url: string, accept: string, signal: AbortSignal) {
    const response = await read(url, {
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal,
      headers: { Accept: accept },
    })
    if (!response.ok || !response.body) {
      throw new Error(`The npm registry returned HTTP ${String(response.status)}.`)
    }
    let size = 0
    return new Response(
      response.body.pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            size += chunk.length
            account(size, chunk.length, accept === '*/*' ? 64 : 80)
            controller.enqueue(chunk)
          },
        }),
      ),
    )
  }

  async function serve(request: Request) {
    const url = new URL(request.url)
    if (
      request.method !== 'GET' ||
      url.origin !== guestRegistry ||
      url.search ||
      url.hash ||
      url.username ||
      url.password ||
      ++requests > 2048
    ) {
      return new Response(null, { status: 403 })
    }
    const pin = pins.get(url.pathname)
    if (pin) {
      const load = { cached: true }
      const bytes = await download(pin, async () => {
        load.cached = false
        return await get(pin.url, '*/*', request.signal)
      })
      if (load.cached) {
        account(bytes.length, bytes.length)
      }
      if (++verified % 25 === 0) {
        log(`Verified ${String(verified)} runner packages`)
      }
      return new Response(bytes)
    }
    const name = decodeURIComponent(url.pathname.slice(1))
    if (name.length > 214 || !PACKAGE.test(name)) {
      return new Response(null, { status: 404 })
    }
    const accept =
      request.headers.get('accept')?.includes('install-v1') === true
        ? 'application/vnd.npm.install-v1+json'
        : 'application/json'
    const response = await get(`${npm}/${name.replaceAll('/', '%2F')}`, accept, request.signal)
    const metadata = fields(parse(await response.text()))
    if (metadata.get('name') !== name) {
      throw new Error('Unexpected runner package name in registry metadata.')
    }
    const versions = new Map(fields(metadata.get('versions')))
    for (const [version, release] of versions) {
      const data = fields(release)
      const dist = fields(data.get('dist'))
      const integrity = dist.get('integrity')
      if (typeof integrity !== 'string' || !integrity.startsWith('sha512-')) {
        continue
      }
      let archive
      try {
        archive = registryPin(name, version, integrity)
      } catch {
        // Old non-semver releases must not prevent installing a newer one.
        continue
      }
      if (archive.url !== dist.get('tarball')) {
        continue
      }
      const path = new URL(archive.url).pathname
      pins.set(path, archive)
      versions.set(version, {
        ...Object.fromEntries(data),
        dist: { ...Object.fromEntries(dist), tarball: guestRegistry + path },
      })
    }
    return Response.json({
      ...Object.fromEntries(metadata),
      versions: Object.fromEntries(versions),
    })
  }

  return async (request) => {
    try {
      return await serve(request)
    } catch (error) {
      if (!request.signal.aborted) {
        log(error instanceof Error ? error.message : 'Runner registry request failed.')
      }
      return new Response(null, { status: 400 })
    }
  }
}
