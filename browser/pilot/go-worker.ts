// Classic worker. Go's js/wasm runtime delegates file operations to a Node-style
// callback API on globalThis.fs. Only this package's inputs and outputs exist here.
import type { Work } from './go-build.ts'

declare const process: { cwd: () => string }
declare function importScripts(url: string): void
declare function postMessage(data: unknown, transfer: Transferable[]): void
declare class Go {
  readonly importObject: WebAssembly.Imports
  readonly _scheduledTimeouts: Map<number, number>
  argv: string[]
  env: Record<string, string>
  exit: (code: number) => void
  run(instance: WebAssembly.Instance): Promise<void>
}

interface FileData {
  data: Uint8Array
  size: number
}

interface Handle {
  file: FileData
  offset: number
}

type Reply = (error: { code: string } | null, value?: unknown) => void
const flags = {
  O_WRONLY: 1,
  O_RDWR: 2,
  O_CREAT: 64,
  O_TRUNC: 512,
  O_APPEND: 1024,
  O_EXCL: 128,
  O_DIRECTORY: 65536,
}
const encoder = new TextEncoder()
const decoder = new TextDecoder()
const here = /^\.\//u

function file(data: Uint8Array): FileData {
  return { data, size: data.length }
}

function stat(info: FileData | undefined, done: Reply): void {
  if (!info) {
    done({ code: 'ENOENT' })
    return
  }
  done(null, {
    dev: 1,
    ino: 1,
    mode: 0o100644,
    nlink: 1,
    uid: 0,
    gid: 0,
    rdev: 0,
    size: info.size,
    blksize: 4096,
    blocks: 0,
    atimeMs: 0,
    mtimeMs: 0,
    ctimeMs: 0,
    isDirectory: () => false,
  })
}

function filesystem(
  files: Map<string, FileData>,
  resolve: (path: string) => string,
  log: (bytes: Uint8Array) => void,
) {
  const handles = new Map<number, Handle>()
  let descriptor = 2
  const byName = (path: string, done: Reply): void => {
    stat(files.get(resolve(path)), done)
  }
  return {
    constants: flags,
    stat: byName,
    lstat: byName,
    fstat(fd: number, done: Reply) {
      stat(handles.get(fd)?.file, done)
    },
    open(path: string, mode: number, _permissions: number, done: Reply) {
      const name = resolve(path)
      let entry = files.get(name)
      if (mode & flags.O_TRUNC || (!entry && mode & flags.O_CREAT)) {
        entry = file(new Uint8Array())
        files.set(name, entry)
      }
      if (!entry) {
        done({ code: 'ENOENT' })
        return
      }
      descriptor++
      handles.set(descriptor, { file: entry, offset: mode & flags.O_APPEND ? entry.size : 0 })
      done(null, descriptor)
    },
    close(fd: number, done: Reply) {
      handles.delete(fd)
      done(null)
    },
    read(
      fd: number,
      buf: Uint8Array,
      offset: number,
      length: number,
      pos: number | null,
      done: Reply,
    ) {
      const handle = handles.get(fd)
      if (!handle) {
        done({ code: 'EBADF' })
        return
      }
      const start = pos ?? handle.offset
      const count = Math.max(0, Math.min(length, handle.file.size - start))
      buf.set(handle.file.data.subarray(start, start + count), offset)
      if (pos === null) {
        handle.offset += count
      }
      done(null, count)
    },
    write(
      fd: number,
      buf: Uint8Array,
      offset: number,
      length: number,
      pos: number | null,
      done: Reply,
    ) {
      const bytes = buf.subarray(offset, offset + length)
      if (fd < 3) {
        log(bytes)
        done(null, length)
        return
      }
      const handle = handles.get(fd)
      if (!handle) {
        done({ code: 'EBADF' })
        return
      }
      const start = pos ?? handle.offset
      const entry = handle.file
      if (start + length > entry.data.length) {
        const grown = new Uint8Array(Math.max(4096, 2 * entry.data.length, start + length))
        grown.set(entry.data)
        entry.data = grown
      }
      entry.data.set(bytes, start)
      entry.size = Math.max(entry.size, start + length)
      if (pos === null) {
        handle.offset += length
      }
      done(null, length)
    },
    writeSync(_fd: number, bytes: Uint8Array) {
      log(bytes)
      return bytes.length
    },
    unlink(name: string, done: Reply) {
      files.delete(resolve(name))
      done(null)
    },
    mkdir(_name: string, _mode: number, done: Reply) {
      done(null)
    },
    rmdir(_name: string, done: Reply) {
      done(null)
    },
    chmod(_name: string, _mode: number, done: Reply) {
      done(null)
    },
    fchmod(_fd: number, _mode: number, done: Reply) {
      done(null)
    },
    fsync(_fd: number, done: Reply) {
      done(null)
    },
  }
}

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
  const resolve = (path: string): string =>
    path.startsWith('/') ? path : `${cwd}/${path.replace(here, '')}`
  Object.assign(globalThis, {
    path: { resolve },
    fs: filesystem(files, resolve, (bytes) => {
      output += decoder.decode(bytes)
    }),
  })
  Object.assign(process, { cwd: () => cwd })
  for (const [directory, [tool = '', ...args]] of job.args) {
    const module = modules.get(tool)
    if (!module) {
      throw new Error('Missing Go compiler tool.')
    }
    cwd = directory
    const go = new Go()
    files.set('/args', file(encoder.encode(args.map((arg) => JSON.stringify(arg)).join('\n'))))
    go.argv = [tool, '@/args']
    go.env = {
      GOOS: 'linux',
      GOARCH: 'amd64',
      GOMAXPROCS: '1',
      GOROOT: '/g',
      GOPATH: '/root',
      TMPDIR: '/tmp',
    }
    let status = 0
    go.exit = (code) => {
      status = code
    }
    // oxlint-disable-next-line no-await-in-loop -- asm, compile and pack share output files in that order.
    await go.run(await WebAssembly.instantiate(module, go.importObject))
    // A worker outlives each individual tool. Don't let a pending timer
    // retain a previous Wasm heap or call back into an exited Go runtime.
    // oxlint-disable-next-line no-underscore-dangle -- wasm_exec.js exposes the timer handles here.
    for (const timer of go._scheduledTimeouts.values()) {
      clearTimeout(timer)
    }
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

importScripts('./wasm_exec.js')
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
