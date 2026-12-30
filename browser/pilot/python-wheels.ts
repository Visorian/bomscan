import { coverageOf, coverageText } from '../../shared/coverage.ts'
import { array, fields, parse } from '../../shared/json.ts'
import { sha256 } from './inputs.ts'
import type { BuildLog, Inventory } from './messages.ts'
import { publishedWheels } from './pypi.ts'
import type { PublishedWheel } from './pypi.ts'
import { compareVersion } from './python-marker.ts'
import { packageName } from './python.ts'
import type { PythonSet } from './python.ts'
import { packTar } from './tar-manifests.ts'

export type WheelScan = (wheels: Uint8Array) => Promise<Uint8Array<ArrayBuffer>>

const DOWNLOAD_LIMIT = 128 * 1024 ** 2
const FILES = 'https://files.pythonhosted.org/'
const WHEEL = /^(\w[\w.]*)-([\w.!+]+)(?:-\d\w*)?-([\w.]+)-([\w.]+)-([\w.]+)\.whl$/u
const MINOR = /^3\.(\d+)/u
const CP3 = /^cp3(\d{1,2})$/u
const PY3 = /^py3(\d{0,2})$/u
const GLIBC = /^manylinux_2_(\d{1,3})_x86_64$/u
const LEGACY = new Map([
  ['any', 0],
  ['linux_x86_64', 1],
  ['manylinux1_x86_64', 5],
  ['manylinux2010_x86_64', 12],
  ['manylinux2014_x86_64', 17],
])

function pythonRank(python: string, abi: string, minor: number): number {
  const cpython = Number(CP3.exec(python)?.[1])
  if (abi === 'abi3' && cpython <= minor) {
    return cpython === minor ? 900 : 500 + cpython
  }
  if (cpython === minor) {
    return abi === python ? 1000 : Number(abi === 'none') * 800
  }
  const generic = PY3.exec(python)?.[1]
  if (abi !== 'none' || generic === undefined || Number(generic) > minor) {
    return 0
  }
  // Installers try the exact Python tag, then py3, then older versions.
  if (generic === '') {
    return 399
  }
  return Number(generic) === minor ? 400 : 100 + Number(generic)
}

/** Rank a wheel like an installer for CPython on Linux x86_64 with glibc. 0 means incompatible. */
export function wheelRank(filename: string, version: string): number {
  const tags = WHEEL.exec(filename)
    ?.slice(3)
    .map((tag) => tag.split('.'))
  const [pythons = [], abis = [], platforms = []] = tags ?? []
  const minor = Number(MINOR.exec(version)?.[1])
  let best = 0
  for (const platform of platforms) {
    const glibc = LEGACY.get(platform) ?? Number(GLIBC.exec(platform)?.[1] ?? -1)
    for (const python of glibc === -1 ? [] : pythons) {
      for (const abi of abis) {
        const rank = pythonRank(python, abi, minor)
        if (rank > 0) {
          best = Math.max(best, Number(platform !== 'any') * 1e6 + rank * 1000 + glibc)
        }
      }
    }
  }
  return best
}

async function selectWheel(
  set: PythonSet,
  { name, version }: PythonSet['packages'][number],
  python: string,
  signal: AbortSignal,
): Promise<PublishedWheel> {
  const locked = set.files.get(`${name}@${version}`)
  const direct = locked?.flatMap(({ sha256: hash, url, size }) =>
    url === undefined || size === undefined
      ? []
      : [
          {
            filename: decodeURIComponent(url.slice(url.lastIndexOf('/') + 1)),
            url,
            size,
            sha256: hash,
          },
        ],
  )
  const candidates =
    direct && direct.length > 0
      ? direct
      : (await publishedWheels(name, version, signal)).filter(
          (wheel) => !locked || locked.some((file) => file.sha256 === wheel.sha256),
        )
  let best: PublishedWheel | undefined
  let rank = 0
  for (const wheel of candidates) {
    const match = WHEEL.exec(wheel.filename)
    const byteCount = wheel.size
    if (
      !wheel.url.startsWith(FILES) ||
      !Number.isSafeInteger(byteCount) ||
      byteCount <= 0 ||
      match?.[2] === undefined ||
      packageName(match[1]) !== name ||
      (match[2] !== version && compareVersion(match[2], '==', version) !== true)
    ) {
      continue
    }
    const next = wheelRank(wheel.filename, python)
    if (next > rank) {
      best = wheel
      rank = next
    }
  }
  if (!best) {
    throw new Error('No locked wheel fits this Python version on Linux x86_64.')
  }
  return best
}

async function downloadWheel(wheel: PublishedWheel, signal: AbortSignal) {
  const response = await fetch(wheel.url, {
    cache: 'force-cache',
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    signal,
  })
  if (!response.ok || !response.body) {
    throw new Error(`The download failed with HTTP ${String(response.status)}.`)
  }
  const bytes = new Uint8Array(wheel.size)
  let offset = 0
  for await (const chunk of response.body) {
    if (chunk.length > wheel.size - offset) {
      throw new Error('The download exceeds its declared size.')
    }
    bytes.set(chunk, offset)
    offset += chunk.length
  }
  if (offset !== wheel.size || (await sha256(bytes)) !== wheel.sha256) {
    throw new Error('The integrity check failed.')
  }
  return bytes
}

/** Run six at a time. Report failures by package and keep the other results. */
async function each<T, R>(
  items: readonly T[],
  name: (item: T) => string,
  missed: Set<string>,
  log: BuildLog,
  action: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = []
  const queue = items.values()
  async function worker() {
    for (const item of queue) {
      try {
        // oxlint-disable-next-line no-await-in-loop -- bound concurrent requests and memory.
        results.push(await action(item))
      } catch (error) {
        missed.add(name(item))
        log(`Skipped the wheel of ${name(item)}. ${error instanceof Error ? error.message : ''}`)
      }
    }
  }
  await Promise.all(Array.from({ length: 6 }, worker))
  return results
}

/** Catalog the wheels an installer would choose. A lockfile cannot name the
 * packages vendored or declared inside them. Nothing is installed or run. */
export async function wheelInventory(
  set: PythonSet,
  python: string,
  name: string,
  log: BuildLog,
  scan: WheelScan,
): Promise<{ inventory?: Inventory; warnings: string[] }> {
  const signal = AbortSignal.timeout(5 * 60_000)
  const missed = new Set<string>()
  log(`Selecting wheels for ${String(set.packages.length)} Python packages`, 66)
  const wheels = await each(
    set.packages,
    (pkg) => pkg.name,
    missed,
    log,
    async (pkg) => ({ name: pkg.name, wheel: await selectWheel(set, pkg, python, signal) }),
  )
  // Spend the limit on the smallest wheels, so that a repeated scan covers the same ones.
  let total = 0
  const selected = wheels
    .toSorted((a, b) => a.wheel.size - b.wheel.size || (a.name < b.name ? -1 : 1))
    .filter((item) => {
      total += item.wheel.size
      if (total > DOWNLOAD_LIMIT) {
        missed.add(item.name)
        log(`Skipped the wheel of ${item.name}. Wheel downloads are limited to 128 MiB.`)
      }
      return total <= DOWNLOAD_LIMIT
    })
  let done = 0
  const entries = await each(
    selected,
    (item) => item.name,
    missed,
    log,
    async ({ wheel }) => {
      const bytes = await downloadWheel(wheel, signal)
      done += 1
      log(
        `Verified ${String(done)} / ${String(selected.length)} wheels`,
        67 + (7 * done) / selected.length,
      )
      return { path: wheel.filename, bytes }
    },
  )
  const warnings: string[] = []
  let inventory: Inventory | undefined
  if (entries.length > 0) {
    const archive = packTar(entries.toSorted((a, b) => (a.path < b.path ? -1 : 1)))
    log(`Scanning ${String(entries.length)} verified wheels`, 75)
    try {
      const result = fields(parse(new TextDecoder().decode(await scan(archive))))
      const sbom = result.get('sbom')
      const coverage = coverageOf(result.get('coverage'))
      if (coverage?.complete !== true) {
        warnings.push(`Wheel contents: ${coverageText(coverage)}`)
      }
      const path = `${name}.wheels.tar`
      inventory = {
        artifact: new File([archive], path, { type: 'application/x-tar' }),
        sbom: new File([JSON.stringify(sbom)], `${name}.wheels.cdx.json`, {
          type: 'application/json',
        }),
        components: array(fields(sbom).get('components')).length,
        kind: 'dependencies',
        scope: `Contents of ${String(entries.length)} verified wheels for CPython ${python} on Linux x86_64 with glibc. Includes packages vendored in them or listed in their SBOMs. Nothing was installed or run.`,
      }
    } catch (error) {
      warnings.push('The wheel scan failed. Results cover only the locked packages.')
      log(`Wheel scan unavailable. ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  if (missed.size > 0) {
    const names = [...missed].toSorted()
    const more = names.length > 5 ? ` and ${String(names.length - 5)} more` : ''
    warnings.push(
      `Could not check the wheel contents of ${names.slice(0, 5).join(', ')}${more}. Packages vendored in them may be missing.`,
    )
  }
  return inventory ? { inventory, warnings } : { warnings }
}
