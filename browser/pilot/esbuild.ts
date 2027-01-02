import { parse } from '../../shared/json.ts'
import { mount, resolvePath } from './go-fs.ts'
import type { FileData } from './go-fs.ts'
import { runTool } from './go-tool.ts'
import { download } from './inputs.ts'
import { extractGzipTar } from './tar-manifests.ts'

const version = '0.28.2'
const compiler = {
  url: `https://registry.npmjs.org/esbuild-wasm/-/esbuild-wasm-${version}.tgz`,
  sha512:
    'GccVwhv3mmOUVQHCQm2Ox/rby8n/EqUwvZxE6Pjfikrq/lWw9g9WX/u9EykWnpot3Ko6j426DgQdea2xWKIAQA==',
}
const MiB = 1024 ** 2
const MAX_GRAPH = 32 * MiB
// The response also holds the messages.
const MAX_RESPONSE = MAX_GRAPH + MiB

export async function loadEsbuild(): Promise<WebAssembly.Module> {
  const archive = new Blob([await download(compiler)])
  const path = 'package/esbuild.wasm'
  const files = await extractGzipTar(archive.stream(), {
    filter: (name) => name === path,
    maxFileBytes: 32 * MiB,
  })
  return await WebAssembly.compile(files.get(path) ?? new Uint8Array())
}

interface Globals {
  readonly Go?: unknown
  readonly fs?: unknown
  readonly path?: unknown
  readonly process?: unknown
}
function globals(): Globals {
  const { Go, fs, path, process }: Globals = globalThis
  return { Go, fs, path, process }
}

// The constructor must match the Go release that built the module, not the SDK's.
async function loadRuntime(): Promise<unknown> {
  const saved = globals()
  try {
    await import('esbuild-wasm/wasm_exec.js')
    return globals().Go
  } finally {
    Object.assign(globalThis, saved)
  }
}
let runtime: Promise<unknown> | undefined

type Value = boolean | number | string | readonly Value[] | { readonly [key: string]: Value }
type Bytes = Uint8Array<ArrayBuffer>
const encoder = new TextEncoder()
const decoder = new TextDecoder()

function uint32(value: number): Bytes {
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, value, true)
  return bytes
}

function prefixed(text: string): Bytes[] {
  const bytes = encoder.encode(text)
  return [uint32(bytes.length), bytes]
}

function encode(value: Value): Bytes[] {
  if (typeof value === 'boolean') {
    return [Uint8Array.of(1, Number(value))]
  }
  if (typeof value === 'number') {
    return [Uint8Array.of(2), uint32(value)]
  }
  if (typeof value === 'string') {
    return [Uint8Array.of(3), ...prefixed(value)]
  }
  if (Array.isArray(value)) {
    const items: readonly Value[] = value
    return [Uint8Array.of(5), uint32(items.length), ...items.flatMap((item) => encode(item))]
  }
  const entries = Object.entries(value)
  const pairs = entries.flatMap(([key, item]) => prefixed(key).concat(encode(item)))
  return [Uint8Array.of(6), uint32(entries.length), ...pairs]
}

/** Reads the only response, which follows the version that esbuild sends first. */
function decode(bytes: Bytes) {
  const view = new DataView(bytes.buffer)
  let at = 0
  function number() {
    at += 4
    return view.getUint32(at - 4, true)
  }
  function slice() {
    const length = number()
    at += length
    return bytes.subarray(at - length, at)
  }
  const text = () => decoder.decode(slice())
  function list<T>(item: () => T): T[] {
    return Array.from({ length: number() }, item)
  }
  const kinds: (() => unknown)[] = [
    () => null,
    () => view.getUint8(at++) !== 0,
    number,
    text,
    slice,
    () => list(value),
    () => new Map(list(() => [text(), value()] as const)),
  ]
  function value(): unknown {
    const read = kinds[view.getUint8(at++)]
    if (!read) {
      throw new Error('Unexpected esbuild response.')
    }
    return read()
  }
  slice()
  // Skip the length and the ID.
  at += 8
  return value()
}

export interface EsbuildResult {
  readonly success: boolean
  readonly diagnostics: string
  /** With `--metafile`, esbuild's input and output graph as JSON. */
  readonly metafile: Uint8Array | undefined
}

/** Runs esbuild once with command line arguments. It reads and writes the disk. Await each call
 * before the next one, because they share the globals. */
export async function esbuild(
  module: WebAssembly.Module,
  disk: Map<string, FileData>,
  cwd: string,
  args: readonly string[],
): Promise<EsbuildResult> {
  // Go's loader accepts 8 KiB of arguments, too few for the routes of a large
  // project. esbuild's service mode reads the same arguments from stdin.
  const request = encode({
    command: 'build',
    key: 0,
    context: false,
    write: true,
    entries: [],
    nodePaths: [],
    absWorkingDir: cwd,
    flags: ['--log-level=info', ...args],
  })
  const length = request.reduce((total, part) => total + part.length, 4)
  const input = new Blob([uint32(length), uint32(0), ...request])
  const stdin = new Uint8Array(await input.arrayBuffer())
  const output: Bytes[] = []
  let size = 0
  const stderr = new TextDecoder()
  let diagnostics = ''
  const constructor = await (runtime ??= loadRuntime())
  const saved = globals()
  let status: number
  try {
    mount(
      disk,
      (path) => resolvePath(path, cwd),
      (bytes, fd) => {
        if (fd === 1) {
          size += bytes.length
          if (size <= MAX_RESPONSE) {
            output.push(bytes.slice())
          }
        } else {
          diagnostics += stderr.decode(bytes, { stream: true })
        }
      },
      stdin,
    )
    Object.assign(globalThis, { Go: constructor, process: { ...process, cwd: () => cwd } })
    status = await runTool(module, ['esbuild', `--service=${version}`], {})
  } finally {
    Object.assign(globalThis, saved)
  }
  if (status !== 0) {
    throw new Error(diagnostics || 'esbuild stopped without a result.')
  }
  if (size > MAX_RESPONSE) {
    throw new Error('The bundle dependency graph is too large.')
  }
  const response = decode(new Uint8Array(await new Blob(output).arrayBuffer()))
  if (!(response instanceof Map)) {
    throw new TypeError('Unexpected esbuild response.')
  }
  const errors: unknown = response.get('errors')
  const metafile: unknown = response.get('metafile')
  return {
    success: Array.isArray(errors) && errors.length === 0,
    // esbuild does not print an error about the arguments themselves.
    diagnostics: response.has('error') ? String(response.get('error')) : diagnostics,
    metafile: metafile instanceof Uint8Array ? metafile : undefined,
  }
}

/** The graph in a metafile. */
export function bundleGraph(metafile: Uint8Array | undefined): unknown {
  if (!metafile || metafile.length > MAX_GRAPH) {
    throw new Error('Could not read the bundle dependency graph.')
  }
  return parse(decoder.decode(metafile))
}
