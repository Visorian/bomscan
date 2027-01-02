import { expand, zipBody } from './go-fs.ts'
import { sha256 } from './inputs.ts'

/** Where one file of a ZIP starts, its compressed and expanded size and its method. */
export type ZipEntry = [offset: number, length: number, size: number, deflated: boolean]

export interface HashPart {
  bytes: Uint8Array<ArrayBuffer>
  entries: ZipEntry[]
}

/** One digest per entry, or null if an entry cannot be read. */
export type HashReply = string[] | null

interface Helper {
  worker: Worker
  reply?: (sums: HashReply) => void
}

const HELPERS = 4
const MIN_PART = 8_000_000
// Inflating and hashing a small file costs about as much as 20 kB of a large one.
const ENTRY_COST = 20_000

const weight = (entry: ZipEntry) => entry[2] + ENTRY_COST

export async function hashEntries(
  zip: Uint8Array,
  entries: readonly ZipEntry[],
): Promise<string[]> {
  const sums: Promise<string>[] = []
  for (const [offset, length, size, deflated] of entries) {
    const data = zip.subarray(offset, offset + length)
    // oxlint-disable-next-line no-await-in-loop -- keep few expanded files in memory.
    sums.push(sha256(await expand(data, size, deflated)))
  }
  return await Promise.all(sums)
}

function split(entries: readonly ZipEntry[]): ZipEntry[][] {
  const total = entries.reduce((sum, entry) => sum + weight(entry), 0)
  const share = Math.max(MIN_PART, total / HELPERS)
  const parts: ZipEntry[][] = []
  let size = share
  for (const entry of entries) {
    if (size >= share) {
      parts.push([])
      size = 0
    }
    parts.at(-1)?.push(entry)
    size += weight(entry)
  }
  return parts
}

// The page has no shared memory. Send only the bytes of these entries.
function pack(zip: Uint8Array, entries: readonly ZipEntry[]): HashPart {
  const bodies = entries.map(([offset, length]) => zip.subarray(offset, offset + length))
  const bytes = new Uint8Array(bodies.reduce((sum, body) => sum + body.length, 0))
  let at = 0
  const packed = entries.map((entry, index): ZipEntry => {
    const body = bodies[index] ?? new Uint8Array()
    const offset = at
    bytes.set(body, offset)
    at += body.length
    return [offset, body.length, entry[2], entry[3]]
  })
  return { bytes, entries: packed }
}

/** Hashes the files of module ZIPs in helper workers. */
export function hashPool(): {
  hash: (zip: Uint8Array, headers: readonly ZipEntry[]) => Promise<HashReply>
  close: () => void
} {
  const helpers: Helper[] = []
  const idle: Helper[] = []
  const waiting: ((helper: Helper) => void)[] = []
  let failed = false

  function start(): Helper {
    const worker = new Worker(new URL('go-hash-worker.js', location.href), { type: 'module' })
    const helper: Helper = { worker }
    helpers.push(helper)
    worker.addEventListener('message', ({ data }: MessageEvent<HashReply>) => {
      helper.reply?.(data)
    })
    worker.addEventListener('error', (event) => {
      // An unhandled error also reaches the page, which then stops the build.
      event.preventDefault()
      failed = true
      helper.reply?.(null)
    })
    return helper
  }

  async function hashPart(zip: Uint8Array, entries: readonly ZipEntry[]): Promise<HashReply> {
    const helper =
      idle.pop() ??
      (helpers.length < HELPERS
        ? start()
        : await new Promise<Helper>((resolve) => {
            waiting.push(resolve)
          }))
    try {
      if (failed) {
        return null
      }
      const part = pack(zip, entries)
      return await new Promise<HashReply>((resolve) => {
        helper.reply = resolve
        helper.worker.postMessage(part, [part.bytes.buffer])
      })
    } finally {
      const next = waiting.shift()
      if (next) {
        next(helper)
      } else {
        idle.push(helper)
      }
    }
  }

  return {
    /** Returns null if an entry has no valid local header. */
    async hash(zip, headers) {
      const entries: ZipEntry[] = []
      for (const [header, ...rest] of headers) {
        const offset = zipBody(zip, header)
        if (offset === undefined) {
          return null
        }
        entries.push([offset, ...rest])
      }
      if (!failed) {
        try {
          const sums = await Promise.all(
            split(entries).map(async (part) => await hashPart(zip, part)),
          )
          if (sums.every((part) => part !== null)) {
            return sums.flat()
          }
        } catch {
          // The browser refused to start a helper.
          failed = true
        }
      }
      return await hashEntries(zip, entries)
    },
    close() {
      for (const { worker } of helpers) {
        worker.terminate()
      }
    },
  }
}
