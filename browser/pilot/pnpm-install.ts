import type { MemoryFs } from 'unkernel/web'

import { array, fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { PACKAGE, registryPin } from './javascript-npm.ts'
import type { Manifest, PackagePin } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { pnpmLockDocument } from './pnpm-lock.ts'

interface Archive {
  name: string
  pin: PackagePin
  destinations: string[]
}

interface Link {
  directory: string
  name: string
  target: string
}

const UNSAFE = /[\\\p{Cc}]/u
const COMMAND = /^\w[\w.-]*$/u
const decoder = new TextDecoder('utf-8', { fatal: true })

function relative(path: string, archive = false) {
  return (
    !UNSAFE.test(path) &&
    path
      .split('/')
      .every(
        (part) =>
          part !== '' && part !== '.' && part !== '..' && (archive || part !== 'node_modules'),
      )
  )
}

function compatible(pkg: Manifest) {
  for (const [field, target] of [
    ['os', 'linux'],
    ['cpu', 'arm64'],
    ['libc', 'musl'],
  ] as const) {
    const value = pkg.get(field)
    if (value === undefined) {
      continue
    }
    const choices = typeof value === 'string' ? [value] : array(value).map((part) => string(part))
    if (
      choices.includes(`!${target}`) ||
      (!choices.includes(target) &&
        !choices.includes('any') &&
        choices.some((item) => !item.startsWith('!')))
    ) {
      return false
    }
  }
  return true
}

function workspace(owner: string, ref: string, importers: Manifest) {
  const path = owner === '.' ? [] : owner.split('/')
  for (const part of ref.slice(5).split('/')) {
    if (part === '..' && path.length > 0) {
      path.pop()
    } else if (part !== '.') {
      if (!relative(part)) {
        throw new Error(`Invalid pnpm workspace link: ${ref}.`)
      }
      path.push(part)
    }
  }
  const target = path.join('/')
  if (!relative(target) || !importers.has(target)) {
    throw new Error(`Invalid pnpm workspace link: ${ref}.`)
  }
  return target
}

function graph(lock: unknown, source: MemoryFs, bundle: boolean) {
  const data = pnpmLockDocument(lock)
  if (data.get('lockfileVersion') !== '9.0' || data.has('patchedDependencies')) {
    throw new Error('Expected pnpm lockfile v9 without patched dependencies.')
  }
  const importers = fields(data.get('importers'))
  const packages = fields(data.get('packages') ?? {})
  const snapshots = fields(data.get('snapshots') ?? {})
  const archives = new Map<string, Archive>()
  const locations = new Map<string, { directory: string; target: string }>()
  const links: Link[] = []

  function locate(key: string) {
    const known = locations.get(key)
    if (known !== undefined) {
      return known
    }
    // A snapshot includes its peer context. Only the part before '(' identifies
    // the archive. Keep a separate node_modules directory for each context.
    const peers = key.indexOf('(')
    const id = peers === -1 ? key : key.slice(0, peers)
    const pkg = fields(packages.get(id))
    if (!compatible(pkg)) {
      return null
    }
    const name = id.slice(0, id.lastIndexOf('@'))
    const version = id.slice(id.lastIndexOf('@') + 1)
    const resolution = fields(pkg.get('resolution'))
    const pin = registryPin(name, version, string(resolution.get('integrity')))
    if (resolution.has('tarball') && resolution.get('tarball') !== pin.url) {
      throw new Error(`Expected an npm registry tarball for ${id}.`)
    }
    // esbuild source maps need versioned paths. Use the same store layout as
    // the entry compiler and isolate each peer context in its own directory.
    const directory = bundle
      ? `node_modules/.bun/${name.replace('/', '+')}@${version}+${locations.size.toString(16).padStart(16, '0')}/node_modules/`
      : `node_modules/.pnpm/${String(locations.size)}/node_modules/`
    const location = { directory, target: directory + name }
    locations.set(key, location)
    const archive = archives.get(id) ?? { name, pin, destinations: [] }
    archive.destinations.push(location.target)
    archives.set(id, archive)
    return location
  }

  function dependencies(owner: string, directory: string, record: Manifest, local: boolean) {
    const sections = local
      ? ['dependencies', 'devDependencies', 'optionalDependencies']
      : ['dependencies', 'optionalDependencies']
    for (const section of sections) {
      for (const [name, value] of optional(record.get(section), fields) ?? []) {
        if (!PACKAGE.test(name) || name === 'node_modules') {
          throw new Error(`Invalid pnpm dependency: ${name}.`)
        }
        const ref = string(local ? fields(value).get('version') : value)
        if (local && ref.startsWith('link:')) {
          links.push({ directory, name, target: workspace(owner, ref, importers) })
          continue
        }
        const key = snapshots.has(`${name}@${ref}`) ? `${name}@${ref}` : ref
        if (!snapshots.has(key)) {
          throw new Error(`Missing pnpm snapshot for ${name}@${ref}.`)
        }
        const dest = locate(key)
        if (dest !== null) {
          links.push({ directory, name, target: dest.target })
        }
      }
    }
  }

  for (const [owner, importer] of importers) {
    const dir = owner === '.' ? '' : `${owner}/`
    if (
      (owner !== '.' && !relative(owner)) ||
      !source.exists(`${dir}package.json`) ||
      source.exists(`${dir}node_modules`)
    ) {
      throw new Error(`Invalid pnpm importer: ${owner}.`)
    }
    dependencies(owner, `${dir}node_modules/`, fields(importer), true)
  }
  // Iterating the growing map traverses reachable snapshots once, even in cycles.
  for (const [key, { directory }] of locations) {
    dependencies(key, directory, fields(snapshots.get(key)), false)
  }
  return { archives, links }
}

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

// npm publishes ustar and GNU tar files, with occasional pax headers. Only write regular
// files below the package root. Links are synthesized from the lock graph.
function unpack(bytes: Uint8Array, archive: Archive, source: MemoryFs) {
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
    const gnu = magic === 'ustar  '
    if (
      (magic !== 'ustar' && !gnu) ||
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
    // GNU uses the ustar prefix area for timestamps and other metadata.
    const prefix = gnu ? '' : text(header, 345, 155)
    const raw = extended ?? (prefix ? `${prefix}/` : '') + text(header, 0, 100)
    const path = raw.replaceAll('/./', '/')
    extended = undefined
    if (type === '5') {
      continue
    }
    if ((type !== '0' && type !== '') || !path.includes('/') || !relative(path, true)) {
      throw new Error(`Unsupported npm tar entry: ${path}.`)
    }
    const file = path.slice(path.indexOf('/') + 1)
    const mode = (octal(header, 100, 8) & 0o111) === 0 ? 0o644 : 0o755
    for (const dir of archive.destinations) {
      source.writeFile(`${dir}/${file}`, payload, { mode })
    }
  }
  const manifest = fields(parse(source.readText(`${archive.destinations[0]}/package.json`)))
  if (manifest.get('name') !== archive.name || manifest.get('version') !== archive.pin.version) {
    throw new Error(`Unexpected npm package identity for ${archive.name}.`)
  }
}

// Prisma generate uses its own Wasm build, but checks for an engine path
// before running. Point only that invocation at the bundled binary. Commands
// that actually need a native engine must still fail in the offline guest.
const prisma = `#!/bin/sh
if [ "$1" = generate ] && [ -z "$PRISMA_SCHEMA_ENGINE_BINARY" ]; then
  export PRISMA_SCHEMA_ENGINE_BINARY="\${0%/*}/../prisma/build/prisma_schema_build_bg.wasm"
  export CHECKPOINT_DISABLE=1
fi
exec "$0.cli" "$@"
`

function link(source: MemoryFs, { directory, name, target }: Link, bundleRoot?: string) {
  const path = directory + name
  if (path === target) {
    return
  }
  source.writeLink(path, `${bundleRoot ?? '/tmp/project'}/${target}`)
  if (bundleRoot !== undefined) {
    return
  }
  const bin = fields(parse(source.readText(`${target}/package.json`))).get('bin')
  const commands =
    typeof bin === 'string'
      ? new Map([[name.slice(name.lastIndexOf('/') + 1), bin]])
      : optional(bin, fields)
  for (const [key, value] of commands ?? []) {
    const raw = string(value)
    const file = raw.startsWith('./') ? raw.slice(2) : raw
    if (!COMMAND.test(key) || !relative(file)) {
      throw new Error(`Invalid executable in ${name}.`)
    }
    const command = `${directory}.bin/${key}`
    if (!source.exists(command)) {
      const executable = `${target}/${file}`
      if (source.exists(executable)) {
        source.setattr(executable, { mode: 0o755 })
      }
      if (
        key === 'prisma' &&
        name === 'prisma' &&
        source.exists(`${target}/build/prisma_schema_build_bg.wasm`)
      ) {
        source.writeLink(`${command}.cli`, `/tmp/project/${executable}`)
        source.writeFile(command, prisma, { mode: 0o755 })
      } else {
        source.writeLink(command, `/tmp/project/${executable}`)
      }
    }
  }
}

/** Install registry packages in the host-backed project tree without lifecycle scripts. */
export async function pnpmInstall(
  lock: unknown,
  source: MemoryFs,
  log: BuildLog,
  bundleRoot?: string,
): Promise<void> {
  const { archives, links } = graph(lock, source, bundleRoot !== undefined)
  log(`Reading ${String(archives.size)} locked pnpm packages`, 47)
  const queue = archives.values()
  let completed = 0
  let size = 0
  async function extract(bytes: Uint8Array<ArrayBuffer>, archive: Archive) {
    const stream = new Blob([bytes])
      .stream()
      .pipeThrough(new DecompressionStream('gzip'))
      .pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            size += chunk.length * archive.destinations.length
            if (size > 1536 * 1024 ** 2) {
              throw new Error('Unpacked pnpm packages exceed 1.5 GiB.')
            }
            controller.enqueue(chunk)
          },
        }),
      )
    unpack(new Uint8Array(await new Response(stream).arrayBuffer()), archive, source)
  }
  async function install() {
    for (const archive of queue) {
      // oxlint-disable-next-line no-await-in-loop -- bound concurrent downloads and decompression.
      const bytes = await download(archive.pin)
      // oxlint-disable-next-line no-await-in-loop -- release each tar before reading the next.
      await extract(bytes, archive)
      completed++
      if (completed % 50 === 0 || completed === archives.size) {
        log(
          `Verified ${String(completed)} / ${String(archives.size)} packages`,
          47 + (12 * completed) / archives.size,
        )
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(6, archives.size) }, install))
  for (const entry of links) {
    link(source, entry, bundleRoot)
  }
}
