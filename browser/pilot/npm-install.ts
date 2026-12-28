import { array, fields, string } from '../../shared/json.ts'
import { PACKAGE, packageAt, registryPin } from './javascript-npm.ts'
import type { Manifest, PackagePin } from './javascript-npm.ts'

interface Bin {
  path: string
  target: string
}

interface Installation {
  path: string
  pin: PackagePin
  bins: Bin[]
}

const MODULES = 'node_modules/'
const BIN_NAME = /^\w[\w.-]*$/u
const SEGMENT = /^[\w@.-]+$/u

function packageName(path: string) {
  const names = path.slice(MODULES.length).split('/node_modules/')
  const name = names.at(-1)
  if (
    !path.startsWith(MODULES) ||
    name === undefined ||
    names.some((n) => !PACKAGE.test(n) || n === 'node_modules')
  ) {
    throw new Error(`Invalid npm package path: ${path}.`)
  }
  return name
}

function supports(constraint: unknown, platform: string) {
  if (constraint === undefined) {
    return true
  }
  const choices =
    typeof constraint === 'string' ? [constraint] : array(constraint).map((item) => string(item))
  return (
    (choices.length === 1 && choices[0] === 'any') ||
    (!choices.includes(`!${platform}`) &&
      (choices.includes(platform) || choices.every((choice) => choice.startsWith('!'))))
  )
}

function binaryLinks(path: string, name: string, bin: unknown, linked: Set<string>) {
  const bins: Bin[] = []
  if (bin === undefined) {
    return bins
  }
  const command = name.slice(name.lastIndexOf('/') + 1)
  const entries = typeof bin === 'string' ? new Map([[command, bin]]) : fields(bin)
  for (const [key, value] of entries) {
    const file = string(value)
    const target = file.startsWith('./') ? file.slice(2) : file
    if (
      !BIN_NAME.test(key) ||
      target.split('/').some((part) => !SEGMENT.test(part) || part === '.' || part === '..')
    ) {
      throw new Error(`Invalid npm bin for ${path}: ${key}.`)
    }
    const link = `${path.slice(0, -name.length)}.bin/${key}`
    // Multiple packages may expose the same command. npm uses sorted path order.
    if (!linked.has(link)) {
      linked.add(link)
      bins.push({ path: link, target: `../${name}/${target}` })
    }
  }
  return bins
}

function pinFor(pkg: Manifest, name: string) {
  const pin = registryPin(
    string(pkg.get('name') ?? name),
    string(pkg.get('version')),
    string(pkg.get('integrity') ?? ''),
  )
  if (pkg.has('resolved') && pkg.get('resolved') !== pin.url) {
    throw new Error(`Expected an npm registry tarball for ${name}.`)
  }
  return pin
}

/** The directories of the packages that a production install keeps, one for each version. The lock
 * marks a package `dev` only if nothing else needs it. */
export function npmProduction(
  files: ReadonlyMap<string, Uint8Array>,
  installed: (path: string) => boolean,
): string[] {
  const packages = fields(packageAt(files, 'package-lock.json').get('packages'))
  const kept = new Map<string, string>()
  for (const [path, value] of packages) {
    const pkg = fields(value)
    // The first locked copy may belong to a parent for a different platform.
    if (path !== '' && pkg.get('dev') !== true && installed(path)) {
      const id = JSON.stringify([pkg.get('name') ?? packageName(path), pkg.get('version')])
      kept.set(id, kept.get(id) ?? path)
    }
  }
  return [...kept.values()]
}

export function npmLockProblem(lock: Manifest): string | undefined {
  const version = lock.get('lockfileVersion')
  if ((version !== 2 && version !== 3) || !lock.has('packages')) {
    return 'Expected npm package-lock.json v2 or v3.'
  }
  for (const [path, entry] of fields(lock.get('packages'))) {
    const pkg = fields(entry)
    if (pkg.has('link') || (path === '' && pkg.has('workspaces'))) {
      return 'npm workspaces and linked packages are unsupported.'
    }
  }
  return undefined
}

/** Plan registry packages for the Linux arm64 musl guest. download() verifies each pin's bytes. */
export function npmInstall(files: ReadonlyMap<string, Uint8Array>): Installation[] {
  const lock = packageAt(files, 'package-lock.json')
  const problem = npmLockProblem(lock)
  if (problem !== undefined) {
    throw new Error(problem)
  }
  const packages = fields(lock.get('packages'))
  const plan = new Map<string, Installation>()
  const skipped = new Set<string>()
  const linked = new Set<string>()
  for (const path of [...packages.keys()].toSorted()) {
    const pkg = fields(packages.get(path))
    if (path === '') {
      continue
    }
    const name = packageName(path)
    const parent = path.slice(0, Math.max(0, path.lastIndexOf('/node_modules/')))
    if (
      skipped.has(parent) ||
      !supports(pkg.get('os'), 'linux') ||
      !supports(pkg.get('cpu'), 'arm64') ||
      !supports(pkg.get('libc'), 'musl')
    ) {
      skipped.add(path)
      continue
    }
    // npm already packed these files under the parent's node_modules. Only
    // reuse a verified archive when both sides of the lock agree on the child.
    if (pkg.get('inBundle') === true) {
      const owner = plan.get(parent)
      const names = owner && fields(packages.get(parent)).get('bundleDependencies')
      if (
        !owner ||
        !Array.isArray(names) ||
        !names.includes(name) ||
        pkg.has('resolved') ||
        pkg.has('integrity')
      ) {
        throw new Error(`Invalid npm bundled package: ${path}.`)
      }
      owner.bins.push(...binaryLinks(path, name, pkg.get('bin'), linked))
      continue
    }
    plan.set(path, {
      path,
      pin: pinFor(pkg, name),
      bins: binaryLinks(path, name, pkg.get('bin'), linked),
    })
  }
  return [...plan.values()]
}
