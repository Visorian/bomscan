import type { MemoryFs } from 'unkernel/web'

import { fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { PACKAGE, registryPin } from './javascript-npm.ts'
import type { Manifest, PackagePin } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { unpackPackage } from './npm-archive.ts'
import { compatible, pnpmLockDocument, pnpmPath, workspaceLink } from './pnpm-lock.ts'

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

const COMMAND = /^\w[\w.-]*$/u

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
    if (!compatible(pkg, 'arm64', 'musl')) {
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
        if (ref.startsWith('link:')) {
          // Overrides can link a directory outside the workspace. Links from
          // registry packages are relative to the lockfile.
          const target = workspaceLink(local ? owner : '.', ref, (path) =>
            source.exists(path === '.' ? 'package.json' : `${path}/package.json`),
          )
          links.push({ directory, name, target })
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
      (owner !== '.' && !pnpmPath(owner)) ||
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
    if (!COMMAND.test(key) || !pnpmPath(file)) {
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
    await unpackPackage(bytes, archive.destinations, source, (length) => {
      size += length
      if (size > 1536 * 1024 ** 2) {
        throw new Error('Unpacked pnpm packages exceed 1.5 GiB.')
      }
    })
    const manifest = fields(parse(source.readText(`${archive.destinations[0]}/package.json`)))
    if (manifest.get('name') !== archive.name || manifest.get('version') !== archive.pin.version) {
      throw new Error(`Unexpected npm package identity for ${archive.name}.`)
    }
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
  await Promise.all(Array.from({ length: Math.min(16, archives.size) }, install))
  for (const entry of links) {
    link(source, entry, bundleRoot)
  }
}
