const LOCAL = 0x04_03_4b_50
const CENTRAL = 0x02_01_4b_50
const END = 0x06_05_4b_50
const VERSION = 20
const DEFLATE = 8

async function transform(
  bytes: Uint8Array<ArrayBuffer>,
  stream: CompressionStream | DecompressionStream,
): Promise<Uint8Array<ArrayBuffer>> {
  // For many small files, this is much faster in Chrome than streaming a Blob.
  const writer = stream.writable.getWriter()
  void Promise.allSettled([writer.write(bytes), writer.close()])
  return new Uint8Array(await new Response(stream.readable).arrayBuffer())
}

export async function inflate(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return await transform(bytes, new DecompressionStream('deflate-raw'))
}

/** Writes a ZIP in memory with the browser's native compression. */
export function zipFiles(): {
  add: (names: readonly string[], bytes: Uint8Array<ArrayBuffer>) => Promise<void>
  finish: () => Uint8Array<ArrayBuffer>
} {
  const encoder = new TextEncoder()
  const files: { name: Uint8Array; body: Uint8Array; sums: Uint8Array }[] = []
  return {
    async add(names, bytes) {
      // A gzip member wraps the deflated bytes ZIP stores. It ends with
      // their CRC-32 and size, which Web APIs do not offer separately.
      const member = await transform(bytes, new CompressionStream('gzip'))
      if (member[3] !== 0) {
        throw new Error('Unexpected gzip header fields.')
      }
      const body = member.subarray(10, -8)
      const sums = new Uint8Array(12)
      sums.set(member.subarray(-8, -4))
      new DataView(sums.buffer).setUint32(4, body.length, true)
      sums.set(member.subarray(-4), 8)
      files.push(...names.map((name) => ({ name: encoder.encode(name), body, sums })))
    },
    finish() {
      if (files.length > 0xff_ff) {
        throw new Error('Archive exceeds 65,535 files.')
      }
      const size = files.reduce(
        (total, { name, body }) => total + 76 + 2 * name.length + body.length,
        22,
      )
      const out = new Uint8Array(size)
      const view = new DataView(out.buffer)
      const offsets: number[] = []
      let at = 0
      for (const { name, body, sums } of files) {
        offsets.push(at)
        view.setUint32(at, LOCAL, true)
        view.setUint16(at + 4, VERSION, true)
        view.setUint16(at + 8, DEFLATE, true)
        out.set(sums, at + 14)
        view.setUint16(at + 26, name.length, true)
        out.set(name, at + 30)
        out.set(body, at + 30 + name.length)
        at += 30 + name.length + body.length
      }
      const directory = at
      for (const [index, { name, sums }] of files.entries()) {
        view.setUint32(at, CENTRAL, true)
        view.setUint16(at + 4, VERSION, true)
        view.setUint16(at + 6, VERSION, true)
        view.setUint16(at + 10, DEFLATE, true)
        out.set(sums, at + 16)
        view.setUint16(at + 28, name.length, true)
        view.setUint32(at + 42, offsets[index] ?? 0, true)
        out.set(name, at + 46)
        at += 46 + name.length
      }
      view.setUint32(at, END, true)
      view.setUint16(at + 8, files.length, true)
      view.setUint16(at + 10, files.length, true)
      view.setUint32(at + 12, at - directory, true)
      view.setUint32(at + 16, directory, true)
      return out
    },
  }
}
