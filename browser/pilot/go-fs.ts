import { sha256 } from './inputs.ts'
import { inflate } from './zip.ts'

// In-memory callback interface for the Go driver’s syscall/js filesystem.
export interface FileData {
  readonly inode: number
  entries?: Set<string>
  /** Where a symbolic link points. */
  target?: string
  data: Uint8Array
  size: number
  deflated?: boolean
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

// The limit of Linux.
const MAX_LINKS = 40

let inode = 0
export function file(data: Uint8Array): FileData {
  return { inode: ++inode, data, size: data.length }
}

export function link(target: string): FileData {
  return { ...file(new Uint8Array()), target, size: new TextEncoder().encode(target).length }
}

async function expand(data: Uint8Array, size: number, deflated: boolean) {
  const copy = data.slice()
  const bytes = deflated ? await inflate(copy) : copy
  if (bytes.length !== size) {
    throw new Error('Unexpected size of a compressed file.')
  }
  return bytes
}

/** Where the data of a ZIP entry starts, read from its local header. */
function zipBody(zip: Uint8Array, header: number): number | undefined {
  if (header < 0 || header + 30 > zip.length) {
    return undefined
  }
  const view = new DataView(zip.buffer, zip.byteOffset + header, 30)
  return view.getUint32(0, true) === 0x04_03_4b_50
    ? header + 30 + view.getUint16(26, true) + view.getUint16(28, true)
    : undefined
}

function fileMode({ entries, target }: FileData) {
  if (target !== undefined) {
    return 0o120777
  }
  return entries ? 0o40755 : 0o100644
}

function stat(info: FileData | undefined, done: Reply): void {
  if (!info) {
    done({ code: 'ENOENT' })
    return
  }
  done(null, {
    dev: 1,
    ino: info.inode,
    mode: fileMode(info),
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
    isDirectory: () => info.entries !== undefined,
  })
}

export function mount(
  files: Map<string, FileData>,
  resolve: (path: string) => string,
  log: (bytes: Uint8Array, fd: number) => void,
  input?: Uint8Array,
): void {
  const handles = new Map<number, Handle>()
  if (input) {
    handles.set(0, { file: file(input), offset: 0 })
  }
  let descriptor = 2
  let links = false
  // cmd/go discovers packages via readdir.
  function register(path: string, entry: FileData) {
    files.set(path, entry)
    links ||= entry.target !== undefined
    if (path === '/') {
      return
    }
    const slash = path.lastIndexOf('/')
    const parent = path.slice(0, slash) || '/'
    directory(parent).add(path.slice(slash + 1))
  }
  function directory(path: string): Set<string> {
    const existing = files.get(path)?.entries
    if (existing) {
      return existing
    }
    const dir = file(new Uint8Array())
    const entries = new Set<string>()
    dir.entries = entries
    register(path, dir)
    return entries
  }
  function remove(path: string) {
    files.delete(path)
    const slash = path.lastIndexOf('/')
    files.get(path.slice(0, slash) || '/')?.entries?.delete(path.slice(slash + 1))
  }
  for (const [name, entry] of files) {
    register(name, entry)
  }

  /** The path behind every link on the way, or none after too many of them. */
  function real(path: string, last: 'follow' | 'keep' = 'follow'): string | undefined {
    const name = resolve(path)
    if (!links) {
      return name
    }
    const rest = name.split('/').toReversed()
    let found = ''
    let count = 0
    for (let part = rest.pop(); part !== undefined; part = rest.pop()) {
      if (part === '..') {
        found = found.slice(0, Math.max(0, found.lastIndexOf('/')))
      } else if (part && part !== '.') {
        const next = `${found}/${part}`
        const target = files.get(next)?.target
        if (target === undefined || (last === 'keep' && rest.length === 0)) {
          found = next
        } else {
          if (++count > MAX_LINKS) {
            return undefined
          }
          found = target.startsWith('/') ? '' : found
          rest.push(...target.split('/').toReversed())
        }
      }
    }
    return found || '/'
  }
  function statPath(path: string, last: 'follow' | 'keep', done: Reply) {
    const name = real(path, last)
    if (name === undefined) {
      done({ code: 'ELOOP' })
    } else {
      stat(files.get(name), done)
    }
  }
  const fs = {
    constants: flags,
    mountZip(
      archive: string,
      name: string,
      header: number,
      length: number,
      size: number,
      deflated: boolean,
    ) {
      const zip = files.get(archive)
      const offset = zip && zipBody(zip.data, header)
      if (
        !zip ||
        offset === undefined ||
        files.has(name) ||
        offset + length > zip.size ||
        (!deflated && length !== size)
      ) {
        return false
      }
      register(name, { ...file(zip.data.subarray(offset, offset + length)), size, deflated })
      return true
    },
    // Returns an error instead of rejecting for the Go caller, and null if an
    // entry has no local header.
    async hashZip(
      archive: string,
      entries: [header: number, length: number, size: number, deflated: boolean][],
    ) {
      try {
        const zip = files.get(archive)?.data ?? new Uint8Array()
        const sums: Promise<string>[] = []
        for (const [header, length, size, deflated] of entries) {
          const offset = zipBody(zip, header)
          if (offset === undefined) {
            return null
          }
          const data = zip.subarray(offset, offset + length)
          // oxlint-disable-next-line no-await-in-loop -- keep few expanded files in memory.
          sums.push(sha256(await expand(data, size, deflated)))
        }
        return await Promise.all(sums)
      } catch (error) {
        return error
      }
    },
    stat(path: string, done: Reply) {
      statPath(path, 'follow', done)
    },
    lstat(path: string, done: Reply) {
      statPath(path, 'keep', done)
    },
    fstat(fd: number, done: Reply) {
      stat(handles.get(fd)?.file, done)
    },
    async open(path: string, mode: number, _permissions: number, done: Reply) {
      const name = real(path)
      if (name === undefined) {
        done({ code: 'ELOOP' })
        return
      }
      let entry = files.get(name)
      if (entry && mode & flags.O_CREAT && mode & flags.O_EXCL) {
        done({ code: 'EEXIST' })
        return
      }
      if (mode & flags.O_TRUNC || (!entry && mode & flags.O_CREAT)) {
        entry = file(new Uint8Array())
        register(name, entry)
      }
      if (!entry) {
        done({ code: 'ENOENT' })
        return
      }
      // Only open descriptors hold the expanded source. Closing the file
      // releases it while the verified ZIP stays available for later reads.
      if (entry.deflated === true) {
        try {
          entry = { ...entry, data: await expand(entry.data, entry.size, true) }
        } catch {
          done({ code: 'EIO' })
          return
        }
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
        log(bytes, fd)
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
        const grown = new Uint8Array(Math.max(2 * entry.data.length, start + length))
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
    writeSync(fd: number, bytes: Uint8Array) {
      log(bytes, fd)
      return bytes.length
    },
    unlink(name: string, done: Reply) {
      remove(resolve(name))
      done(null)
    },
    readdir(path: string, done: Reply) {
      const dir = files.get(real(path) ?? '')?.entries
      if (dir) {
        done(null, [...dir])
      } else {
        done({ code: 'ENOTDIR' })
      }
    },
    // For the patched Go SDK, which otherwise calls lstat for every name.
    readdirTypes(path: string, done: Reply) {
      const dir = real(path) ?? ''
      const names = files.get(dir)?.entries
      if (names) {
        const parent = dir === '/' ? '' : dir
        done(
          null,
          Array.from(names, (name) =>
            files.get(`${parent}/${name}`)?.entries ? `${name}/` : name,
          ),
        )
      } else {
        done({ code: 'ENOTDIR' })
      }
    },
    mkdir(path: string, _mode: number, done: Reply) {
      const name = resolve(path)
      if (files.has(name)) {
        done({ code: 'EEXIST' })
        return
      }
      directory(name)
      done(null)
    },
    rmdir(path: string, done: Reply) {
      remove(resolve(path))
      done(null)
    },
    rename(oldPath: string, newPath: string, done: Reply) {
      const name = resolve(oldPath)
      const entry = files.get(name)
      if (!entry) {
        done({ code: 'ENOENT' })
        return
      }
      remove(name)
      register(resolve(newPath), entry)
      done(null)
    },
    ftruncate(fd: number, length: number, done: Reply) {
      const entry = handles.get(fd)?.file
      if (!entry) {
        done({ code: 'EBADF' })
        return
      }
      const resized = new Uint8Array(length)
      resized.set(entry.data.subarray(0, Math.min(length, entry.size)))
      entry.data = resized
      entry.size = length
      done(null)
    },
    utimes(_path: string, _atime: number, _mtime: number, done: Reply) {
      done(null)
    },
    readlink(path: string, done: Reply) {
      const target = files.get(real(path, 'keep') ?? '')?.target
      if (target === undefined) {
        done({ code: 'EINVAL' })
      } else {
        done(null, target)
      }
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
  Object.assign(globalThis, { fs, path: { resolve } })
}

export function resolvePath(path: string, dir = '/s'): string {
  const parts: string[] = []
  for (const part of (path.startsWith('/') ? path : `${dir}/${path}`).split('/')) {
    if (part === '..') {
      parts.pop()
    } else if (part && part !== '.') {
      parts.push(part)
    }
  }
  return `/${parts.join('/')}`
}
