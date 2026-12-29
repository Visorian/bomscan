const BLOCK = 512
const MAX_PATH_BYTES = 4096
const MAX_PAX_BYTES = 64 * 1024
const MAX_LONGNAME_BYTES = 8 * 1024
const MAX_MANIFEST_BYTES = 4 * 1024 ** 2
const DEFAULT_MAX_DECOMPRESSED = 128 * 1024 ** 2
const DEFAULT_MAX_ENTRIES = 10_000
const UNSAFE_PATH = /[\p{Cc}\\]/u
const LEADING_DOT_SLASH = /^\.\//u
const LEADING_SLASHES = /^\/+/u
const OCTAL_DIGITS = /^[0-7]+$/u
const NON_PRINTABLE_ASCII = /[^\u0020-\u007E]/gu

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export interface TarFileEntry {
  readonly path: string
  readonly bytes: Uint8Array
}

function validateTarPath(name: string): string {
  const clean = name.replace(LEADING_DOT_SLASH, '')
  if (
    !clean ||
    clean.startsWith('/') ||
    clean.endsWith('/') ||
    UNSAFE_PATH.test(clean) ||
    clean.split('/').some((part) => part === '' || part === '.' || part === '..')
  ) {
    throw new Error(`Invalid tar path: ${name}.`)
  }
  const encoded = encoder.encode(clean)
  if (encoded.length > MAX_PATH_BYTES) {
    throw new Error(`Tar path exceeds ${String(MAX_PATH_BYTES)} bytes.`)
  }
  return clean
}

function buildPaxRecord(key: string, value: string): Uint8Array {
  const suffix = ` ${key}=${value}\n`
  const suffixBytes = encoder.encode(suffix)
  let digits = 1
  for (let attempt = 0; attempt < 8; attempt++) {
    const total = digits + suffixBytes.length
    const actualDigits = String(total).length
    if (actualDigits === digits) {
      return encoder.encode(`${String(total)}${suffix}`)
    }
    digits = actualDigits
  }
  throw new Error('PAX record length did not converge.')
}

function writeHeader(name: string, size: number, typeflag: number): Uint8Array {
  const header = new Uint8Array(BLOCK)
  const nameBytes = encoder.encode(name)
  header.set(nameBytes.subarray(0, 100), 0)
  header.set(encoder.encode('0000644\0'), 100)
  header.set(encoder.encode('0000000\0'), 108)
  header.set(encoder.encode('0000000\0'), 116)
  header.set(encoder.encode(`${size.toString(8).padStart(11, '0')}\0`), 124)
  header.set(encoder.encode('00000000000\0'), 136)
  header.fill(0x20, 148, 156)
  header[156] = typeflag
  header.set(encoder.encode('ustar\0'), 257)
  header.set(encoder.encode('00'), 263)
  let sum = 0
  for (const byte of header) {
    sum += byte
  }
  header.set(encoder.encode(`${sum.toString(8).padStart(6, '0')}\0 `), 148)
  return header
}

function paddedBlocks(data: Uint8Array): Uint8Array {
  const padded = Math.ceil(data.length / BLOCK) * BLOCK
  const out = new Uint8Array(padded)
  out.set(data)
  return out
}

/**
 * Pack regular files into a POSIX ustar archive, automatically emitting PAX
 * extended path headers whenever a path exceeds 100 UTF-8 bytes.
 */
export function packTar(entries: readonly TarFileEntry[]): Uint8Array<ArrayBuffer> {
  const chunks: Uint8Array[] = []
  let total = 0
  for (const entry of entries) {
    const clean = validateTarPath(entry.path)
    const encodedName = encoder.encode(clean)
    if (encodedName.length > 100) {
      const pax = buildPaxRecord('path', clean)
      const paxHeader = writeHeader('PaxHeaders/entry', pax.length, 0x78)
      const paxData = paddedBlocks(pax)
      chunks.push(paxHeader, paxData)
      total += paxHeader.length + paxData.length
    }
    const headerName =
      encodedName.length <= 100 ? clean : clean.slice(0, 96).replaceAll(NON_PRINTABLE_ASCII, '_')
    const header = writeHeader(headerName, entry.bytes.length, 0x30)
    const data = paddedBlocks(entry.bytes)
    chunks.push(header, data)
    total += header.length + data.length
  }
  const trailer = new Uint8Array(2 * BLOCK)
  chunks.push(trailer)
  total += trailer.length
  const archive = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    archive.set(chunk, offset)
    offset += chunk.length
  }
  return archive
}

export async function packGzipTar(
  entries: readonly TarFileEntry[],
): Promise<Uint8Array<ArrayBuffer>> {
  const tar = packTar(entries)
  const stream = new Blob([tar]).stream().pipeThrough(new CompressionStream('gzip'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

function readCString(bytes: Uint8Array): string {
  const nul = bytes.indexOf(0)
  return decoder.decode(nul === -1 ? bytes : bytes.subarray(0, nul))
}

function parseTarSize(field: Uint8Array): number {
  if ((field[0] ?? 0) === 0x80) {
    let size = 0
    for (let i = 1; i < field.length; i++) {
      size = size * 256 + (field[i] ?? 0)
    }
    return size
  }
  const text = readCString(field).trim()
  if (!text) {
    return 0
  }
  if (!OCTAL_DIGITS.test(text)) {
    throw new Error('Invalid tar entry size.')
  }
  return Number.parseInt(text, 8)
}

function parsePaxHeader(data: Uint8Array): { path?: string; size?: number } {
  const result: { path?: string; size?: number } = {}
  let pos = 0
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos)
    if (space <= pos) {
      break
    }
    const len = Math.trunc(Number(decoder.decode(data.subarray(pos, space))))
    const end = pos + len
    if (!Number.isFinite(len) || len <= space - pos + 1 || end > data.length) {
      break
    }
    const record = decoder.decode(data.subarray(space + 1, end - 1))
    const eq = record.indexOf('=')
    if (eq > 0) {
      const key = record.slice(0, eq)
      const val = record.slice(eq + 1)
      if (key === 'path') {
        result.path = val
      } else if (key === 'size') {
        const parsed = Math.trunc(Number(val))
        if (Number.isFinite(parsed) && parsed >= 0) {
          result.size = parsed
        }
      }
    }
    pos = end
  }
  return result
}

function normalizeMemberPath(raw: string, stripTopDir: boolean): string | null {
  let clean = raw.replace(LEADING_DOT_SLASH, '').replace(LEADING_SLASHES, '')
  if (stripTopDir) {
    const slash = clean.indexOf('/')
    if (slash === -1) {
      return null
    }
    clean = clean.slice(slash + 1)
  }
  if (
    !clean ||
    clean.endsWith('/') ||
    UNSAFE_PATH.test(clean) ||
    clean.split('/').some((part) => part === '' || part === '.' || part === '..')
  ) {
    return null
  }
  return clean
}

function isPackageJsonPath(path: string): boolean {
  return path === 'package.json' || path.endsWith('/package.json')
}

interface ExtractOptions {
  readonly stripTopDir?: boolean
  readonly maxBytes?: number
  readonly maxFileBytes?: number
  readonly maxEntries?: number
  readonly filter?: (path: string) => boolean
}

class TarStreamExtractor {
  private readonly stripTopDir: boolean
  private readonly maxBytes: number
  private readonly maxFileBytes: number
  private readonly maxEntries: number
  private readonly include: (path: string) => boolean
  private readonly results = new Map<string, Uint8Array<ArrayBuffer>>()

  private state: 'header' | 'data' | 'pad' | 'done' = 'header'
  private totalBytes = 0
  private readonly headerBuf = new Uint8Array(BLOCK)
  private headerPos = 0
  private zeroBlocks = 0

  private currentKind: 'skip' | 'file' | 'pax' | 'longname' = 'skip'
  private currentPath = ''
  private remaining = 0
  private padRemaining = 0
  private captureBuf: Uint8Array<ArrayBuffer> | null = null
  private capturePos = 0

  private nextPax: { path?: string; size?: number } | null = null
  private nextLongName: string | null = null

  constructor(options: ExtractOptions) {
    this.stripTopDir = options.stripTopDir ?? false
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_DECOMPRESSED
    this.maxFileBytes = options.maxFileBytes ?? MAX_MANIFEST_BYTES
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES
    this.include = options.filter ?? isPackageJsonPath
  }

  push(chunk: Uint8Array): void {
    let offset = 0
    while (offset < chunk.length && this.state !== 'done') {
      if (this.state === 'header') {
        const take = Math.min(BLOCK - this.headerPos, chunk.length - offset)
        this.headerBuf.set(chunk.subarray(offset, offset + take), this.headerPos)
        this.headerPos += take
        offset += take
        this.totalBytes += take
        if (this.totalBytes > this.maxBytes) {
          throw new Error('Decompressed tar archive exceeds size limit.')
        }
        if (this.headerPos === BLOCK) {
          this.headerPos = 0
          this.processHeader()
        }
      } else if (this.state === 'data') {
        const take = Math.min(this.remaining, chunk.length - offset)
        if (this.captureBuf) {
          this.captureBuf.set(chunk.subarray(offset, offset + take), this.capturePos)
          this.capturePos += take
        }
        this.remaining -= take
        offset += take
        this.totalBytes += take
        if (this.totalBytes > this.maxBytes) {
          throw new Error('Decompressed tar archive exceeds size limit.')
        }
        if (this.remaining === 0) {
          this.finishData()
          this.state = this.padRemaining > 0 ? 'pad' : 'header'
        }
      } else {
        const take = Math.min(this.padRemaining, chunk.length - offset)
        this.padRemaining -= take
        offset += take
        this.totalBytes += take
        if (this.totalBytes > this.maxBytes) {
          throw new Error('Decompressed tar archive exceeds size limit.')
        }
        if (this.padRemaining === 0) {
          this.state = 'header'
        }
      }
    }
  }

  finish(): Map<string, Uint8Array<ArrayBuffer>> {
    if (this.state === 'data' || this.state === 'pad' || this.headerPos !== 0) {
      throw new Error('Truncated tar archive.')
    }
    return this.results
  }

  private processHeader(): void {
    if (this.headerBuf.every((byte) => byte === 0)) {
      this.zeroBlocks++
      if (this.zeroBlocks >= 2) {
        this.state = 'done'
      }
      return
    }
    this.zeroBlocks = 0
    const typeByte = this.headerBuf[156] ?? 0
    const typeflag = typeByte === 0 ? '0' : String.fromCodePoint(typeByte)
    const rawName = readCString(this.headerBuf.subarray(0, 100))
    const prefix = readCString(this.headerBuf.subarray(345, 500))
    const ustarName = prefix ? `${prefix}/${rawName}` : rawName
    const rawSize = parseTarSize(this.headerBuf.subarray(124, 136))
    const size = this.nextPax?.size ?? rawSize
    const fullName = this.nextPax?.path ?? this.nextLongName ?? ustarName

    if (typeflag === 'x') {
      if (size > MAX_PAX_BYTES) {
        throw new Error('PAX header exceeds size limit.')
      }
      this.startPayload('pax', '', size)
      return
    }
    if (typeflag === 'L') {
      if (size > MAX_LONGNAME_BYTES) {
        throw new Error('GNU long name header exceeds size limit.')
      }
      this.startPayload('longname', '', size)
      return
    }

    // Consume any pending extended metadata for this entry.
    this.nextPax = null
    this.nextLongName = null

    if (typeflag === '0') {
      const normalized = normalizeMemberPath(fullName, this.stripTopDir)
      if (normalized !== null && this.include(normalized)) {
        if (size > (isPackageJsonPath(normalized) ? MAX_MANIFEST_BYTES : this.maxFileBytes)) {
          throw new RangeError(`Tar manifest ${normalized} exceeds size limit.`)
        }
        if (this.results.size >= this.maxEntries) {
          throw new RangeError('Too many manifests in tar archive.')
        }
        this.startPayload('file', normalized, size)
        return
      }
    }
    this.startPayload('skip', '', size)
  }

  private startPayload(kind: 'skip' | 'file' | 'pax' | 'longname', path: string, size: number) {
    this.currentKind = kind
    this.currentPath = path
    this.remaining = size
    const rem = size % BLOCK
    this.padRemaining = rem === 0 ? 0 : BLOCK - rem
    this.capturePos = 0
    this.captureBuf = kind === 'skip' ? null : new Uint8Array(size)
    if (size === 0) {
      this.finishData()
      this.state = 'header'
    } else {
      this.state = 'data'
    }
  }

  private finishData(): void {
    const buf = this.captureBuf
    this.captureBuf = null
    if (!buf) {
      return
    }
    if (this.currentKind === 'pax') {
      this.nextPax = parsePaxHeader(buf)
    } else if (this.currentKind === 'longname') {
      this.nextLongName = readCString(buf)
    } else if (this.currentKind === 'file') {
      this.results.set(this.currentPath, buf)
    }
  }
}

/**
 * Stream a gzip-compressed npm tarball and extract only `package.json` regular
 * files without buffering non-manifest payloads in memory.
 */
export async function extractTarPackageJsons(
  tgz: Uint8Array<ArrayBuffer>,
  options: ExtractOptions = {},
): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  return await extractGzipTar(new Blob([tgz]).stream(), { stripTopDir: true, ...options })
}

export async function extractGzipTar(
  source: ReadableStream<Uint8Array<ArrayBuffer>>,
  options: ExtractOptions,
): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  const extractor = new TarStreamExtractor(options)
  const reader = source.pipeThrough(new DecompressionStream('gzip')).getReader()
  try {
    let chunk = await reader.read()
    while (!chunk.done) {
      extractor.push(chunk.value)
      // oxlint-disable-next-line no-await-in-loop -- stream chunks sequentially to bound memory.
      chunk = await reader.read()
    }
  } finally {
    reader.releaseLock()
  }
  return extractor.finish()
}

/** Extract matching regular files from an uncompressed POSIX/GNU tar buffer. */
export function extractUncompressedTarEntries(
  tar: Uint8Array,
  options: ExtractOptions = {},
): Map<string, Uint8Array<ArrayBuffer>> {
  const extractor = new TarStreamExtractor({ stripTopDir: false, ...options })
  extractor.push(tar)
  return extractor.finish()
}
