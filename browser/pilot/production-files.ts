import { fields, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import type { PackagePin } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { extractTarPackageJsons, packTar } from './tar-manifests.ts'

const decoder = new TextDecoder()
const pathCollator = new Intl.Collator('en')
const MiB = 1024 ** 2

export interface ProductionPackage {
  name: string
  pin: PackagePin
  dirs: string[]
}

const SCRIPT = /\.[cm]?js$/u
const SOURCE_MAP = /\.[cm]?js\.map$/u
const VENDOR = /(?:^|\/)(?:_?libs|_?vendor|vendors)\/[^/]+$/u
const DESCRIPTION =
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|[^/]*(?:licen|third-party)[^/]*\.(?:json|md|txt)(?:\.gz)?)$/iu

const BINARY = /\.(?:node|exe|dll|jar|ear|war|jpi|hpi|par|sar|nar)$/iu

function packageEvidence(path: string) {
  return path === 'package.json' || path.endsWith('/package.json') || BINARY.test(path)
}

// Only keep siblings that were listed as regular files. A source map alone
// cannot establish whether the generated script is present.
function bundlePath(path: string, marked: ReadonlySet<string>) {
  return marked.has(path) || (SCRIPT.test(path) && (VENDOR.test(path) || marked.has(`${path}.map`)))
}

export function runnerBundleFiles(paths: readonly string[], marked: ReadonlySet<string>): string[] {
  return paths.filter(
    (path) =>
      bundlePath(path, marked) || (path.includes('/node_modules/') && DESCRIPTION.test(path)),
  )
}

function bundleFiles(files: ReadonlyMap<string, Uint8Array>) {
  const marked = new Set<string>()
  for (const [path, bytes] of files) {
    if (SOURCE_MAP.test(path)) {
      const text = decoder.decode(bytes)
      if (text.includes('node_modules') || text.includes(String.raw`\u`)) {
        marked.add(path)
      }
    } else if (SCRIPT.test(path) && decoder.decode(bytes).includes('node_modules/')) {
      marked.add(path)
    }
  }
  return new Set([...files.keys()].filter((path) => bundlePath(path, marked)))
}

export async function productionFiles(
  groups: ReadonlyMap<string, ProductionPackage>,
  mode: 'Yarn' | 'pnpm' | 'pnpm-lock.yaml',
  log: BuildLog,
  rootManifest?: { path: string; bytes: Uint8Array },
  fetchArchive = download,
): Promise<{ bytes: Uint8Array<ArrayBuffer>; warnings: string[] }> {
  // An explicit root install may include large compiler addons and framework bundles.
  const root = mode === 'pnpm-lock.yaml'
  const manager = root ? 'pnpm' : mode
  const downloadMiB = root ? 256 : 192
  const archiveMiB = root ? 384 : 128
  const directPaths = new Set<string>()
  for (const pkg of groups.values()) {
    for (const dir of pkg.dirs) {
      directPaths.add(`${dir}/package.json`)
    }
  }
  let kept = 0
  let extraBytes = 0
  const warnings: string[] = []
  const bundles = new Map<string, Uint8Array>()
  log(`Verifying ${String(groups.size)} installed production ${manager} packages`, 48)
  const outputs = new Map<string, Uint8Array>()
  let totalBytes = 0
  let verified = 0
  const queue = groups.values()
  const stop = new AbortController()

  function omitBundles() {
    if (warnings.length === 0) {
      bundles.clear()
      warnings.push(
        'Bundled JavaScript in dependencies exceeded the archive limit and was omitted.',
      )
    }
  }

  async function extract(tgz: Uint8Array<ArrayBuffer>) {
    if (manager === 'Yarn') {
      return await extractTarPackageJsons(tgz)
    }
    const limits = { maxFileBytes: (root ? 128 : 64) * MiB, maxBytes: (root ? 192 : 128) * MiB }
    if (warnings.length === 0) {
      try {
        return await extractTarPackageJsons(tgz, {
          filter: (path) =>
            packageEvidence(path) ||
            SCRIPT.test(path) ||
            SOURCE_MAP.test(path) ||
            DESCRIPTION.test(path),
          ...limits,
        })
      } catch (error) {
        if (!(error instanceof RangeError)) {
          throw error
        }
        omitBundles()
      }
    }
    return await extractTarPackageJsons(tgz, { filter: packageEvidence, ...limits })
  }

  async function worker(): Promise<void> {
    for (const pkg of queue) {
      // oxlint-disable-next-line no-await-in-loop -- bound concurrent tarball downloads and memory.
      const tgz = await fetchArchive(pkg.pin, undefined, stop.signal)
      totalBytes += tgz.length
      if (totalBytes > downloadMiB * MiB) {
        throw new Error(`${manager} downloads exceed ${String(downloadMiB)} MiB.`)
      }
      // oxlint-disable-next-line no-await-in-loop -- stream and extract manifests sequentially per worker.
      const files = await extract(tgz)
      stop.signal.throwIfAborted()
      const rootPkg = files.get('package.json')
      if (!rootPkg) {
        throw new Error(`Missing package.json inside ${pkg.name}@${pkg.pin.version}.`)
      }
      const parsed = fields(parse(decoder.decode(rootPkg)))
      if (
        string(parsed.get('name')) !== pkg.name ||
        string(parsed.get('version')) !== pkg.pin.version
      ) {
        throw new Error(`Tarball manifest mismatch for ${pkg.name}@${pkg.pin.version}.`)
      }
      const candidates = bundleFiles(files)
      for (const dir of pkg.dirs) {
        for (const [subPath, bytes] of files) {
          const fullPath = `${dir}/${subPath}`
          if (subPath !== 'package.json' && directPaths.has(fullPath)) {
            continue
          }
          if (packageEvidence(subPath)) {
            kept += bytes.length
            outputs.set(fullPath, bytes)
          } else if (
            warnings.length === 0 &&
            candidates.size > 0 &&
            (candidates.has(subPath) || DESCRIPTION.test(subPath))
          ) {
            extraBytes += bytes.length
            bundles.set(fullPath, bytes)
          }
          if (outputs.size > 10_000 || kept > archiveMiB * MiB) {
            throw new Error(
              `Production package files exceed 10,000 files or ${String(archiveMiB)} MiB.`,
            )
          }
          // Preserve the complete manifest inventory regardless of download order.
          if (
            warnings.length === 0 &&
            (outputs.size + bundles.size > 10_000 || kept + extraBytes > archiveMiB * MiB)
          ) {
            omitBundles()
          }
        }
      }
      verified++
      if (verified % Math.ceil(groups.size / 40) === 0 || verified === groups.size) {
        log(
          `Verified ${String(verified)} / ${String(groups.size)} production ${manager} packages`,
          48 + (16 * verified) / groups.size,
        )
      }
    }
  }

  try {
    await Promise.all(Array.from({ length: Math.min(groups.size, root ? 3 : 16) }, worker))
  } finally {
    // A fallback build can start after a failure. Don't compete with it.
    stop.abort()
  }
  if (rootManifest) {
    outputs.set(rootManifest.path, rootManifest.bytes)
  }
  const entries = [...outputs, ...bundles]
    .toSorted(([a], [b]) => pathCollator.compare(a, b))
    .map(([path, bytes]) => ({ path, bytes }))
  if (entries.length === 0) {
    throw new Error(`No production ${manager} packages found.`)
  }
  log(`Scanning ${String(entries.length)} verified ${manager} package files`, 67)
  return { bytes: packTar(entries), warnings }
}
