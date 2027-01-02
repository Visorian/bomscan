import { NotFoundError } from '@tsrs/wasm/core'
import type { FileStat, HostFileSystem } from '@tsrs/wasm/core'
import type { MemoryFs } from 'unkernel/web'

interface Node {
  readonly type: 'dir' | 'file' | 'symlink'
  readonly size: number
  readonly mtimeNs: bigint
  /** Only set for contents written in this transaction. */
  readonly data?: Uint8Array
}

interface Place {
  /** The path behind every link. */
  readonly path: string
  readonly node: Node | undefined
}

const kinds = { dir: 'd', file: 'f', symlink: 'l' } as const
const MAX_LINKS = 40
const NO_NAME = /^\.{0,2}$/u
const MODULE_LOOKUP = /\/(?:node_modules|package\.json)$/u

function parentOf(path: string) {
  return path.slice(0, Math.max(1, path.lastIndexOf('/')))
}

/**
 * The guest's mounts as a compiler sees them. Changes stay in memory and are visible to later
 * reads until commit() applies them. MemoryFs does not follow links, so this resolves them and
 * refuses every path that leaves the mounts.
 */
export class Transaction implements HostFileSystem {
  readonly #mounts: ReadonlyMap<string, MemoryFs>
  /** By resolved path. Undefined marks a removed entry, each one below a removed directory too. */
  readonly #changes = new Map<string, Node | undefined>()
  readonly #changedNames = new Map<string, Set<string>>()
  readonly #directories = new Map<string, Place>()
  #clock = 0n
  #links = 0
  /** Why the result must not be used, even if the compiler reports success. */
  problem: string | undefined

  constructor(mounts: ReadonlyMap<string, MemoryFs>) {
    this.#mounts = mounts
  }

  get changed(): boolean {
    return this.#changes.size > 0
  }

  #refuse(path: string): Error {
    this.problem ??= `${path} is outside the project and its packages.`
    return new Error(`${path}: Permission denied`)
  }

  #mount(path: string): { fs: MemoryFs; path: string } | undefined {
    for (const [root, fs] of this.#mounts) {
      if (path === root || path.startsWith(`${root}/`)) {
        return { fs, path: path.slice(root.length) }
      }
    }
    return undefined
  }

  #base(path: string): Node | undefined {
    const mount = this.#mount(path)
    if (mount) {
      const attr = mount.fs.stat(mount.path)
      return (
        attr && {
          type: attr.type,
          size: attr.size ?? 0,
          mtimeNs: BigInt(Math.round((attr.mtimeMs ?? 0) * 1e6)),
        }
      )
    }
    const prefix = path === '/' ? path : `${path}/`
    if ([...this.#mounts.keys()].some((root) => root.startsWith(prefix))) {
      return { type: 'dir', size: 0, mtimeNs: 0n }
    }
    // Every module lookup also tries the directories above the project. The guest has none there.
    if (MODULE_LOOKUP.test(path) && this.#base(parentOf(path))) {
      return undefined
    }
    throw this.#refuse(path)
  }

  #node(path: string) {
    return this.#changes.has(path) ? this.#changes.get(path) : this.#base(path)
  }

  #directory(path: string): Place {
    const known = this.#directories.get(path)
    if (known) {
      return known
    }
    const place = this.#resolve(path)
    this.#directories.set(path, place)
    return place
  }

  #resolve(path: string): Place {
    if (!path.startsWith('/')) {
      throw this.#refuse(path)
    }
    if (path === '/') {
      return { path, node: this.#node(path) }
    }
    const name = path.slice(path.lastIndexOf('/') + 1)
    const parent = this.#directory(parentOf(path))
    if (name === '' || name === '.') {
      return parent
    }
    if (parent.node && parent.node.type !== 'dir') {
      throw new NotFoundError(path)
    }
    if (name === '..') {
      if (!parent.node) {
        throw new NotFoundError(path)
      }
      const above = parentOf(parent.path)
      return { path: above, node: this.#node(above) }
    }
    const at = `${parent.path === '/' ? '' : parent.path}/${name}`
    const node = parent.node && this.#node(at)
    const mount = this.#mount(at)
    if (node?.type !== 'symlink' || !mount) {
      return { path: at, node }
    }
    if (this.#links >= MAX_LINKS) {
      throw new Error(`${path}: Too many levels of symbolic links`)
    }
    this.#links++
    try {
      const target = mount.fs.readlink(mount.path)
      return this.#resolve(target.startsWith('/') ? target : `${parent.path}/${target}`)
    } finally {
      this.#links--
    }
  }

  #existing(path: string) {
    const { path: at, node } = this.#resolve(path)
    if (!node) {
      throw new NotFoundError(path)
    }
    return { at, node }
  }

  #change(path: string, node: Node | undefined) {
    if (this.#node(path)?.type !== node?.type) {
      this.#directories.clear()
    }
    this.#changes.set(path, node)
    const parent = parentOf(path)
    const names = this.#changedNames.get(parent) ?? new Set()
    this.#changedNames.set(parent, names.add(path.slice(path.lastIndexOf('/') + 1)))
  }

  #tick() {
    // The compiler compares these times with its own clock, which also reads performance.
    const now = BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6))
    this.#clock = now > this.#clock ? now : this.#clock + 1n
    return this.#clock
  }

  #mkdir(path: string) {
    const node = this.#node(path)
    if (node?.type === 'dir') {
      return
    }
    if (node) {
      throw new Error(`mkdir ${path}: not a directory`)
    }
    this.#mkdir(parentOf(path))
    this.#change(path, { type: 'dir', size: 0, mtimeNs: this.#tick() })
  }

  #content(path: string, node: Node) {
    const mount = this.#mount(path)
    if (node.type !== 'file' || !mount) {
      throw new Error(`${path}: Is a directory`)
    }
    return node.data ?? mount.fs.readFile(mount.path)
  }

  #names(path: string): Map<string, Node['type']> {
    const mount = this.#mount(path)
    if (!mount) {
      throw this.#refuse(path)
    }
    const entries =
      this.#base(path)?.type === 'dir'
        ? mount.fs.readdir(mount.path).map(({ name, type }) => [name, type] as const)
        : []
    const names = new Map(entries)
    for (const name of this.#changedNames.get(path) ?? []) {
      const node = this.#changes.get(`${path}/${name}`)
      if (node) {
        names.set(name, node.type)
      } else {
        names.delete(name)
      }
    }
    return names
  }

  readFile(path: string): Uint8Array {
    const { at, node } = this.#existing(path)
    return this.#content(at, node)
  }

  stat(path: string): FileStat {
    const { node } = this.#existing(path)
    return { kind: node.type === 'dir' ? 'd' : 'f', size: node.size, mtimeNs: node.mtimeNs }
  }

  readDir(path: string): ['f' | 'd' | 'l', string][] {
    const { at, node } = this.#existing(path)
    if (node.type !== 'dir') {
      throw new Error(`${path}: Not a directory`)
    }
    return [...this.#names(at)].map(([name, type]) => [kinds[type], name])
  }

  realpath(path: string): string {
    return this.#existing(path).at
  }

  writeFile(path: string, data: Uint8Array, append: boolean): void {
    const { path: at, node } = this.#resolve(path)
    if (!this.#mount(at)) {
      throw this.#refuse(at)
    }
    if (!node) {
      this.#mkdir(parentOf(at))
    } else if (node.type !== 'file') {
      throw new Error(`open ${path}: is a directory`)
    }
    const before = append && node ? this.#content(at, node) : new Uint8Array()
    const bytes = new Uint8Array(before.length + data.length)
    bytes.set(before)
    bytes.set(data, before.length)
    this.#change(at, { type: 'file', size: bytes.length, mtimeNs: this.#tick(), data: bytes })
  }

  remove(path: string): void {
    const name = path.slice(path.lastIndexOf('/') + 1)
    const parent = this.#directory(parentOf(path))
    if (parent.node?.type !== 'dir') {
      return
    }
    // Like unlink, this removes a link and not the file behind it. Other spellings of a directory
    // need its real path, or the check for the mount root misses them.
    const at = NO_NAME.test(name)
      ? this.#resolve(path).path
      : `${parent.path === '/' ? '' : parent.path}/${name}`
    const node = this.#node(at)
    if (!node) {
      return
    }
    if (this.#mounts.has(at) || !this.#mount(at)) {
      throw this.#refuse(at)
    }
    if (node.type === 'dir') {
      for (const child of this.#names(at).keys()) {
        this.remove(`${at}/${child}`)
      }
    }
    this.#change(at, undefined)
  }

  chtimes(path: string, _atimeNs: bigint, mtimeNs: bigint): void {
    const { at, node } = this.#existing(path)
    if (!this.#mount(at)) {
      throw this.#refuse(at)
    }
    this.#change(at, { ...node, mtimeNs })
    this.#clock = mtimeNs > this.#clock ? mtimeNs : this.#clock
  }

  /** Applies every change at once. Without an await in between, the guest never sees a part of them. */
  commit(): void {
    for (const [path, node] of this.#changes) {
      const mount = this.#mount(path)
      if (mount && mount.fs.stat(mount.path)?.type !== node?.type) {
        mount.fs.rm(mount.path, { recursive: true, force: true })
      }
    }
    for (const [path, node] of this.#changes) {
      const mount = this.#mount(path)
      if (!mount || !node) {
        continue
      }
      if (node.type === 'dir') {
        mount.fs.mkdirp(mount.path)
      } else if (node.data) {
        mount.fs.writeFile(mount.path, node.data)
      }
      mount.fs.setattr(mount.path, { mtimeMs: Number(node.mtimeNs) / 1e6 })
    }
  }
}
