// Classic worker. Go's js/wasm runtime delegates file operations to a Node-style
// callback API on globalThis.fs. Only this package's inputs and outputs exist here.
import type { Work } from './go-build.ts'
import { file, mount, resolvePath } from './go-fs.ts'
import type { FileData } from './go-fs.ts'
import { responseFile } from './go-sdk.ts'
import { runTool } from './go-tool.ts'

declare const process: { cwd: () => string }
declare function importScripts(url: string): void
declare function postMessage(data: unknown, transfer: Transferable[]): void
const encoder = new TextEncoder()
const decoder = new TextDecoder()

const params = new URL(location.href).searchParams
const minor = Number(params.get('minor'))
const sdk = params.get('sdk')
if (sdk === null || !/^\.\/(?:go\/1\.\d+\.\d+\/)?$/u.test(sdk)) {
  throw new Error('Invalid Go worker SDK path.')
}
importScripts(`${sdk}wasm_exec.js`)

// Response files avoid the small argv area wasm_exec.js reserves near the
// start of linear memory. Packages like runtime have hundreds of source files.
async function run({ job, modules, source }: Work): Promise<Uint8Array<ArrayBuffer>> {
  const files = new Map<string, FileData>()
  for (const [name, data] of source) {
    files.set(name, file(data))
  }
  for (const [name, contents] of Object.entries(job.inject)) {
    files.set(name, file(encoder.encode(contents)))
  }
  let cwd = ''
  let output = ''
  const resolve = (path: string): string => resolvePath(path, cwd)
  mount(files, resolve, (bytes) => {
    output += decoder.decode(bytes)
  })
  Object.assign(process, { cwd: () => cwd })
  for (const [directory, [tool = '', ...args], env] of job.args) {
    const module = modules.get(tool)
    if (!module) {
      throw new Error('Missing Go compiler tool.')
    }
    cwd = directory
    files.set('/args', file(encoder.encode(responseFile(args, minor))))
    // Older versions of pack read argv directly and ignore response files.
    const argv = minor < 27 && tool === 'pack' ? [tool, ...args] : [tool, '@/args']
    // oxlint-disable-next-line no-await-in-loop -- asm, compile and pack share output files in that order.
    const status = await runTool(module, argv, env ?? {})
    if (status !== 0) {
      throw new Error(`${tool} exited ${String(status)}. ${output}`)
    }
  }
  const result = files.get(job.id)
  if (!result) {
    throw new Error(`Missing ${job.id}. ${output}`)
  }
  return result.data.slice(0, result.size)
}

async function respond(work: Work): Promise<void> {
  try {
    const bytes = await run(work)
    postMessage(bytes, [bytes.buffer])
  } catch (error) {
    postMessage(error instanceof Error ? error.message : String(error), [])
  }
}
globalThis.addEventListener('message', ({ data }: MessageEvent<Work>) => {
  void respond(data)
})
