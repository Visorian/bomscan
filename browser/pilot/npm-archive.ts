import type { MemoryFs } from 'unkernel/web'

import { pnpmPath } from './pnpm-lock.ts'

const decoder = new TextDecoder('utf-8', { fatal: true })

function text(header: Uint8Array, start: number, length: number) {
  const field = header.subarray(start, start + length)
  const end = field.indexOf(0)
  return decoder.decode(end === -1 ? field : field.subarray(0, end))
}

const PAX_PATH = /^\d+ path=([^\r\n]+)$/mu
const OCTAL = /^[0-7]+$/u
function octal(header: Uint8Array, start: number, length: number) {
  const value = text(header, start, length).trim()
  if (!OCTAL.test(value)) {
    throw new Error('Invalid npm tar header.')
  }
  return Number.parseInt(value, 8)
}

async function decompress(bytes: Uint8Array<ArrayBuffer>, charge?: (length: number) => void) {
  const chunks: Uint8Array<ArrayBuffer>[] = []
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))
  for await (const chunk of stream) {
    charge?.(chunk.length)
    chunks.push(chunk)
  }
  return new Uint8Array(await new Blob(chunks).arrayBuffer())
}

/** Decompresses a gzip file. Reports the size of each chunk before keeping it. */
export async function gunzip(
  bytes: Uint8Array<ArrayBuffer>,
  charge?: (length: number) => void,
): Promise<Uint8Array<ArrayBuffer>> {
  try {
    return await decompress(bytes, charge)
  } catch (error) {
    // Some old packages, such as nopt 1.0.10, end with zero padding. Browsers reject
    // it. The size field before it can end with up to three zeros of its own.
    const end = bytes.findLastIndex((byte) => byte !== 0) + 1
    for (let length = end; length < Math.min(end + 4, bytes.length); length++) {
      // oxlint-disable-next-line no-await-in-loop -- try one possible end after another.
      const result = await decompress(bytes.subarray(0, length), charge).catch(() => null)
      if (result) {
        return result
      }
    }
    throw error
  }
}

/** Unpacks an npm package on the host, where gzip is native instead of emulated.
 * npm publishes ustar, GNU and old v7 tar files, some with pax headers. Only writes
 * regular files below the package root. Callers synthesize links from the lock. */
export async function unpackPackage(
  archive: Uint8Array<ArrayBuffer>,
  destinations: readonly string[],
  source: MemoryFs,
  charge?: (length: number) => void,
): Promise<void> {
  const bytes = await gunzip(archive, (length) => {
    charge?.(length * destinations.length)
  })
  let offset = 0
  let extended: string | undefined
  while (offset + 512 <= bytes.length && bytes[offset] !== 0) {
    const header = bytes.subarray(offset, offset + 512)
    const checksum = header.reduce(
      (sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte),
      0,
    )
    const length = octal(header, 124, 12)
    const payload = bytes.subarray(offset + 512, offset + 512 + length)
    offset += 512 + Math.ceil(length / 512) * 512
    const magic = text(header, 257, 8)
    const ustar = magic === 'ustar'
    if (
      !(ustar || magic === 'ustar  ' || magic === '') ||
      checksum !== octal(header, 148, 8) ||
      offset > bytes.length
    ) {
      throw new Error('Invalid npm tar archive.')
    }
    const type = text(header, 156, 1)
    if (type === 'x') {
      extended = PAX_PATH.exec(decoder.decode(payload))?.[1]
      continue
    }
    if (type === 'L') {
      extended = text(payload, 0, length)
      continue
    }
    // GNU uses the ustar prefix area for timestamps and other metadata.
    const prefix = ustar ? text(header, 345, 155) : ''
    const raw = extended ?? (prefix ? `${prefix}/` : '') + text(header, 0, 100)
    const path = raw.replaceAll('/./', '/')
    extended = undefined
    // npm ignores links too.
    if (type === '1' || type === '2' || type === '5' || type === 'g') {
      continue
    }
    if ((type !== '0' && type !== '') || !path.includes('/') || !pnpmPath(path, true)) {
      throw new Error(`Unsupported npm tar entry: ${path}.`)
    }
    const file = path.slice(path.indexOf('/') + 1)
    const mode = (octal(header, 100, 8) & 0o111) === 0 ? 0o644 : 0o755
    for (const dir of destinations) {
      source.writeFile(`${dir}/${file}`, payload, { mode })
    }
  }
}
