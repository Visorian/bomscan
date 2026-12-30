import { array, fields, nullable, number, parse, string } from '../../shared/json.ts'
import type { PackageSet } from './lock-inventory.ts'
import type { BuildLog } from './messages.ts'
import { compareVersion, pythonMarker, versionBound } from './python-marker.ts'
import { packageName, VERSION } from './python.ts'

const DEPENDENCY = /^([\w.-]+)(.*)$/u
const MiB = 1024 ** 2

class ResolutionFailure extends Error {}

function constraints(text: string) {
  const spec = text.trim()
  const bounds = spec.startsWith('(') && spec.endsWith(')') ? spec.slice(1, -1) : spec
  if (spec.length > 2048) {
    throw new ResolutionFailure('Oversized PyPI version constraint.')
  }
  return (spec ? bounds.split(',') : []).map((part) => {
    const bound = versionBound(part)
    if (!bound) {
      throw new ResolutionFailure('Unsupported PyPI requirement.')
    }
    return bound
  })
}

type Bounds = ReturnType<typeof constraints>

function accepts(version: string, bounds: Bounds): boolean {
  return bounds.every((bound) => compareVersion(version, bound.operator, bound.version) === true)
}

async function release(
  name: string,
  pin: string | undefined,
  signal: AbortSignal,
  remaining: number,
) {
  if (
    !name ||
    name.length > 200 ||
    packageName(name) !== name ||
    (pin !== undefined && (pin.length > 128 || !VERSION.test(pin)))
  ) {
    throw new ResolutionFailure('Invalid PyPI package identity.')
  }
  const path = pin === undefined ? name : `${name}/${encodeURIComponent(pin)}`
  const response = await fetch(`https://pypi.org/pypi/${path}/json`, {
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    signal,
  })
  if (response.status !== 200 || !response.body) {
    throw new ResolutionFailure('Unavailable PyPI metadata.')
  }
  let size = 0
  const chunks: Uint8Array<ArrayBuffer>[] = []
  for await (const chunk of response.body) {
    size += chunk.length
    if (size > 8 * MiB || size > remaining) {
      throw new ResolutionFailure('PyPI downloads exceeded 8 MiB per release or 32 MiB total.')
    }
    chunks.push(chunk)
  }
  return { data: fields(parse(await new Blob(chunks).text())), size }
}

/** A wheel as PyPI describes it. */
export interface PublishedWheel {
  filename: string
  url: string
  size: number
  sha256: string
}

/** The wheels of a release. A lock can still use a release that was yanked later. */
export async function publishedWheels(
  name: string,
  version: string,
  signal: AbortSignal,
): Promise<PublishedWheel[]> {
  const { data } = await release(name, version, signal, 8 * MiB)
  return array(data.get('urls')).flatMap((item) => {
    const file = fields(item)
    return file.get('packagetype') === 'bdist_wheel'
      ? [
          {
            filename: string(file.get('filename')),
            url: string(file.get('url')),
            size: number(file.get('size')),
            sha256: string(fields(file.get('digests')).get('sha256')),
          },
        ]
      : []
  })
}

async function metadata(
  name: string,
  pin: string | undefined,
  signal: AbortSignal,
  remaining: number,
) {
  const { data, size } = await release(name, pin, signal, remaining)
  const info = fields(data.get('info'))
  const version = string(info.get('version'))
  if (
    packageName(info.get('name')) !== name ||
    info.get('yanked') !== false ||
    version.length > 128 ||
    (pin === undefined ? compareVersion(version, '==', version) !== true : version !== pin)
  ) {
    throw new ResolutionFailure('Unexpected PyPI release.')
  }
  return { version, info, size }
}

// Visit each package once. A later edge can still invalidate a version and all
// its descendants, so publish no inferred packages until every constraint holds.
async function resolve(result: PackageSet, version: string, log: BuildLog) {
  const signal = AbortSignal.timeout(45_000)
  const graph = new Map<string, Bounds>()
  const pins = new Map<string, string>()
  for (const pkg of result.packages) {
    if (pins.has(pkg.name)) {
      throw new ResolutionFailure('Conflicting requirements.txt pins.')
    }
    graph.set(pkg.name, [])
    pins.set(pkg.name, pkg.version)
  }

  const inferred = []
  let remaining = 32 * MiB
  for (const [name, bounds] of graph) {
    if (graph.size > 256) {
      throw new ResolutionFailure('The PyPI graph exceeds 256 packages.')
    }
    const pin =
      pins.get(name) ??
      bounds.find((bound) => bound.operator === '==' && !bound.version.endsWith('.*'))?.version
    // oxlint-disable-next-line no-await-in-loop -- Keep a single PyPI response in memory.
    const pkg = await metadata(name, pin, signal, remaining)
    remaining -= pkg.size
    if (
      !accepts(pkg.version, bounds) ||
      !accepts(version, constraints(nullable(pkg.info.get('requires_python'), string) ?? ''))
    ) {
      throw new ResolutionFailure('Incompatible PyPI release.')
    }
    if (!pins.has(name)) {
      inferred.push({ name, version: pkg.version })
      pins.set(name, pkg.version)
    }
    const dependencies = nullable(pkg.info.get('requires_dist'), array) ?? []
    if (dependencies.length > 512) {
      throw new ResolutionFailure('Too many PyPI dependencies.')
    }
    for (const dependency of dependencies) {
      const row = string(dependency)
      if (row.length > 2048) {
        throw new ResolutionFailure('Oversized PyPI dependency.')
      }
      const marker = row.indexOf(';')
      const active = marker === -1 || pythonMarker(row.slice(marker + 1), version)
      if (active === false) {
        continue
      }
      const [, raw, range] =
        DEPENDENCY.exec((marker === -1 ? row : row.slice(0, marker)).trim()) ?? []
      const target = packageName(raw)
      if (active === undefined || !target || range === undefined) {
        throw new ResolutionFailure('Unsupported PyPI dependency.')
      }
      const added = constraints(range)
      const existing = pins.get(target)
      if (existing !== undefined && !accepts(existing, added)) {
        throw new ResolutionFailure('Conflicting PyPI constraints.')
      }
      const required = graph.get(target) ?? []
      required.push(...added)
      if (required.length > 512) {
        throw new ResolutionFailure('Too many PyPI constraints.')
      }
      graph.set(target, required)
    }
    log(`Checked PyPI metadata for ${name}`)
  }
  return inferred
}

export async function resolveRequirements(
  result: PackageSet,
  version: string,
  log: BuildLog,
): Promise<void> {
  if (result.packages.length === 0 || result.skipped > 0) {
    result.coverage += ' Unlisted dependencies were not resolved.'
    return
  }
  log('Resolving runtime dependencies from PyPI')
  try {
    const added = await resolve(result, version, log)
    result.packages.push(...added)
    result.coverage +=
      ' PyPI metadata supplied transitive dependencies. Unpinned versions use current releases and may change. Installation was not verified.'
  } catch (error) {
    // Network and parser errors can contain arbitrary metadata.
    const reason =
      error instanceof ResolutionFailure ? error.message : 'Could not read PyPI metadata.'
    result.skipped += 1
    result.coverage += ` Partial inventory. ${reason} Only direct pins are included.`
    log(`${reason} Keeping the listed pins.`)
  }
}
