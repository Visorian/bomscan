import { array, fields, optional, string } from '../../shared/json.ts'
import type { DependencyInput } from './dependency-input.ts'
import { checkPackageCount } from './lock-inventory.ts'
import type { PackageSet } from './lock-inventory.ts'
import { compareVersion, pythonMarker, versionBound } from './python-marker.ts'

type Active = (marker: unknown) => boolean

/** An archive the lock allows for a release. Only uv also records where it is. */
interface LockedFile {
  sha256: string
  url?: string
  size?: number
}

export interface PythonSet extends PackageSet {
  /** Locked archives by `name@version`. A release without an entry has no locked hashes. */
  files: Map<string, LockedFile[]>
}

type Entry = ReadonlyMap<string, unknown>

const CPYTHON = /^3\.\d{1,2}(?:\.\d{1,3})?$/u
const NAME = /^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$/u
const SEPARATORS = /[._-]+/gu
// PEP 440 versions, excluding ranges, wildcards and arbitrary equality.
export const VERSION =
  /^v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|alpha|b|beta|c|rc|pre|preview)[-_.]?\d*)?(?:-\d+|[-_.]?(?:post|rev|r)[-_.]?\d*)?(?:[-_.]?dev[-_.]?\d*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$/iu
const REQUIREMENT = /^([\w.-]+)(?:\[[\w., -]+\])?\s*==\s*(\S+)$/u
const CONTINUATION = /\\\r?\n/gu
const LINES = /[^\r\n]+/gu
const COMMENT = /\s#.*$/u
const SHA256 = /^sha256:([\da-f]{64})$/iu
const HASH = /\s--hash[= ]sha(?:256|384|512):[\da-fA-F]+(?=\s|$)/gu
const PUBLIC_INDEX = /^(?:--index-url[= ]|-i ?)https:\/\/pypi\.org\/simple\/?$/u
const INDEX_OPTION = /^(?:--(?:extra-index-url|index-url|find-links|no-index)\b|-[if])/u

export function packageName(value: unknown): string {
  return typeof value === 'string' && NAME.test(value)
    ? value.toLowerCase().replaceAll(SEPARATORS, '-')
    : ''
}

function lockedFile(hash: unknown): LockedFile[] {
  const sha256 = typeof hash === 'string' ? SHA256.exec(hash)?.[1]?.toLowerCase() : undefined
  return sha256 === undefined ? [] : [{ sha256 }]
}

function add(
  result: PythonSet,
  name: unknown,
  version: unknown,
  publicIndex: boolean,
  files?: LockedFile[],
  pins?: Set<string>,
): void {
  const normalized = packageName(name)
  if (publicIndex && normalized && typeof version === 'string' && VERSION.test(version)) {
    const key = `${normalized}@${version}`
    if (pins) {
      if (pins.has(key)) {
        return
      }
      pins.add(key)
    }
    if (files) {
      result.files.set(key, files)
    }
    checkPackageCount(result.packages.length + 1)
    result.packages.push({ name: normalized, version })
  } else {
    result.skipped += 1
  }
}

function pypi(url: unknown): boolean {
  return url === 'https://pypi.org/simple' || url === 'https://pypi.org/simple/'
}

function requirements(result: PythonSet, text: string, active: Active): void {
  result.coverage = 'Exact requirements.txt pins.'
  const pins = new Set<string>()
  for (const [raw] of text.replaceAll(CONTINUATION, '').matchAll(LINES)) {
    const line = raw.trim().replace(COMMENT, '').trimEnd()
    if (!line || line.startsWith('#') || PUBLIC_INDEX.test(line)) {
      continue
    }
    if (INDEX_OPTION.test(line)) {
      throw new Error('Cannot verify PyPI origins with custom package sources in requirements.txt.')
    }
    const marker = line.indexOf(';')
    if (
      marker !== -1 &&
      !active(
        line
          .slice(marker + 1)
          .replaceAll(HASH, '')
          .trim(),
      )
    ) {
      continue
    }
    const pin = REQUIREMENT.exec(
      (marker === -1 ? line : line.slice(0, marker)).replaceAll(HASH, '').trimEnd(),
    )
    if (pin?.[0].includes('[') === true) {
      result.skipped += 1
      result.coverage = 'Exact requirements.txt pins. Requested extras are excluded.'
    }
    const hashes = Array.from(line.matchAll(HASH), ([hash]) => hash.trim().slice('--hash='.length))
    const files = hashes.length > 0 ? hashes.flatMap((hash) => lockedFile(hash.trim())) : undefined
    add(result, pin?.[1], pin?.[2], true, files, pins)
  }
}

function pipenv(result: PythonSet, lock: Entry, active: Active): void {
  result.coverage = 'Locked Pipenv default packages only.'
  const sources = optional(fields(lock.get('_meta') ?? {}).get('sources'), array)?.map((item) =>
    fields(item),
  )
  const indexes = new Map(sources?.map((source) => [source.get('name'), pypi(source.get('url'))]))
  for (const [name, data] of fields(lock.get('default'))) {
    const pkg = fields(data)
    if (!active(pkg.get('markers'))) {
      continue
    }
    const index = pkg.get('index') ?? sources?.[0]?.get('name') ?? 'pypi'
    const publicIndex = sources ? indexes.get(index) === true : index === 'pypi'
    const version = string(pkg.get('version') ?? '')
    const direct = ['file', 'path', 'git', 'hg', 'svn', 'bzr', 'editable', 'url'].some((key) =>
      pkg.has(key),
    )
    add(
      result,
      name,
      version.startsWith('==') ? version.slice(2) : null,
      publicIndex && !direct,
      array(pkg.get('hashes') ?? []).flatMap((hash) => lockedFile(hash)),
    )
  }
}

function poetry(result: PythonSet, lock: Entry, active: Active): void {
  result.coverage = 'Non-optional Poetry main packages.'
  // Poetry 1.4 and earlier list the files of all packages in one table.
  const table = fields(fields(lock.get('metadata') ?? {}).get('files') ?? {})
  for (const item of array(lock.get('package'))) {
    const pkg = fields(item)
    const groups = optional(pkg.get('groups'), array)
    const main = groups ? groups.includes('main') : (pkg.get('category') ?? 'main') === 'main'
    if (main && pkg.get('optional') !== true) {
      const markers = pkg.get('markers')
      if (!active(typeof markers === 'object' && markers ? fields(markers).get('main') : markers)) {
        continue
      }
      if (!groups && !pkg.has('category')) {
        result.coverage =
          'This Poetry lock lacks group labels and may include development packages.'
      }
      const source = optional(pkg.get('source'), fields)
      const publicIndex = !source || (source.get('type') === 'legacy' && pypi(source.get('url')))
      const files = array(pkg.get('files') ?? table.get(string(pkg.get('name'))) ?? [])
      add(
        result,
        pkg.get('name'),
        pkg.get('version'),
        publicIndex,
        files.flatMap((file) => lockedFile(fields(file).get('hash'))),
      )
    }
  }
}

function uv(result: PythonSet, lock: Entry, project: unknown, active: Active): void {
  if (lock.has('version') && lock.get('version') !== 1) {
    throw new Error('Python scans need uv.lock version 1.')
  }
  result.coverage = 'Locked uv runtime dependencies. Development groups and extras are excluded.'
  const root = packageName(fields(fields(project ?? {}).get('project') ?? {}).get('name'))
  const members = new Set(
    array(fields(lock.get('manifest') ?? {}).get('members') ?? []).map((name) => packageName(name)),
  )
  const pending = new Set<Entry>()
  const workspace = new Set<Entry>()
  const index = new Map<string, Entry | null>()
  for (const item of array(lock.get('package'))) {
    const pkg = fields(item)
    const name = packageName(pkg.get('name'))
    const source = fields(pkg.get('source') ?? {})
    const local = source.get('virtual') ?? source.get('editable')
    if (local === '.' && (!root || root === name)) {
      pending.add(pkg)
    } else if (typeof local === 'string' && members.has(name)) {
      workspace.add(pkg)
    }
    // Keep only unambiguous references. uv adds version and source to distinguish forks.
    for (const version of new Set([undefined, pkg.get('version')])) {
      for (const origin of new Set([undefined, pkg.get('source')])) {
        const key = JSON.stringify([name, version, origin])
        index.set(key, index.has(key) ? null : pkg)
      }
    }
  }
  if (pending.size === 0 && !root) {
    for (const pkg of workspace) {
      pending.add(pkg)
    }
  }
  if (pending.size === 0) {
    throw new Error('Could not find the local project or workspace members in uv.lock.')
  }
  for (const pkg of pending) {
    const source = fields(pkg.get('source') ?? {})
    if (!source.has('editable') && !source.has('virtual')) {
      add(
        result,
        pkg.get('name'),
        pkg.get('version'),
        source.size === 1 && pypi(source.get('registry')),
        array(pkg.get('wheels') ?? []).flatMap((item) => {
          const wheel = fields(item)
          const [file] = lockedFile(wheel.get('hash'))
          const url = wheel.get('url')
          const size = wheel.get('size')
          return file && typeof url === 'string' && typeof size === 'number'
            ? [{ ...file, url, size }]
            : (file ?? [])
        }),
      )
    }
    for (const dependency of array(pkg.get('dependencies') ?? [])) {
      const edge = fields(dependency)
      if (!active(edge.get('marker'))) {
        continue
      }
      const name = packageName(edge.get('name'))
      const key = JSON.stringify([name, edge.get('version'), edge.get('source')])
      const match = index.get(key)
      if (!name || !match) {
        result.skipped += 1
        result.coverage =
          'Partial uv runtime dependencies. Some references are missing or ambiguous. Extras are excluded.'
      } else {
        pending.add(match)
      }
    }
  }
}

export function pythonPackages(
  input: Exclude<DependencyInput, 'Cargo.lock'>,
  data: unknown,
  project?: unknown,
  version = '3.14',
): PythonSet {
  const result: PythonSet = { packages: [], skipped: 0, coverage: '', files: new Map() }
  if (!CPYTHON.test(version)) {
    throw new Error('Enter a CPython version such as 3.14 or 3.14.1.')
  }
  let unsupported = 0
  function active(marker: unknown): boolean {
    if (marker === undefined) {
      return true
    }
    const match = typeof marker === 'string' ? pythonMarker(marker, version) : undefined
    if (match === undefined) {
      unsupported += 1
      result.skipped += 1
    }
    return match === true
  }
  switch (input) {
    case 'uv.lock': {
      const lock = fields(data)
      const required = string(lock.get('requires-python') ?? '')
      if (required) {
        const matches =
          required.length <= 256
            ? required.split(',').map((part) => {
                const bound = versionBound(part)
                return bound && compareVersion(version, bound.operator, bound.version)
              })
            : [undefined]
        if (matches.includes(undefined)) {
          throw new Error('Cannot evaluate the Python version range in uv.lock.')
        }
        if (matches.includes(false)) {
          throw new Error(`uv.lock requires Python ${required}. Change CPython in Build options.`)
        }
      }
      uv(result, lock, project, active)
      break
    }
    case 'poetry.lock': {
      poetry(result, fields(data), active)
      break
    }
    case 'Pipfile.lock': {
      pipenv(result, fields(data), active)
      break
    }
    case 'requirements.txt': {
      requirements(result, string(data), active)
      break
    }
  }
  result.coverage += ` Evaluated markers for CPython ${version} on Linux x86_64.`
  if (unsupported > 0) {
    result.coverage += ' Some markers are unsupported.'
  }
  return result
}
