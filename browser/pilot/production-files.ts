import { fields, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import type { PackagePin } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { extractTarPackageJsons, packTar } from './tar-manifests.ts'

const decoder = new TextDecoder()
const pathCollator = new Intl.Collator('en')
const DOWNLOAD_LIMIT = 192 * 1024 ** 2

export interface ProductionPackage {
  name: string
  pin: PackagePin
  dirs: string[]
}

function packageEvidence(path: string) {
  return path === 'package.json' || path.endsWith('/package.json') || path.endsWith('.node')
}

/** Verify each registry archive once. Keep nested manifests and, for pnpm
 * workspace scans, native addons that can contain embedded package metadata. */
export async function productionFiles(
  groups: ReadonlyMap<string, ProductionPackage>,
  manager: 'Yarn' | 'pnpm',
  log: BuildLog,
  rootManifest?: { path: string; bytes: Uint8Array },
  fetchArchive = download,
): Promise<Uint8Array<ArrayBuffer>> {
  const directPaths = new Set<string>()
  for (const pkg of groups.values()) {
    for (const dir of pkg.dirs) {
      directPaths.add(`${dir}/package.json`)
    }
  }
  let kept = 0
  log(`Verifying ${String(groups.size)} installed production ${manager} packages`, 48)
  const outputs = new Map<string, Uint8Array>()
  let totalBytes = 0
  let verified = 0
  const queue = groups.values()

  async function worker(): Promise<void> {
    for (const pkg of queue) {
      // oxlint-disable-next-line no-await-in-loop -- bound concurrent tarball downloads and memory.
      const tgz = await fetchArchive(pkg.pin)
      totalBytes += tgz.length
      if (totalBytes > DOWNLOAD_LIMIT) {
        throw new Error(`${manager} downloads exceed 192 MiB.`)
      }
      // oxlint-disable-next-line no-await-in-loop -- stream and extract manifests sequentially per worker.
      const manifests = await extractTarPackageJsons(
        tgz,
        manager === 'pnpm'
          ? {
              filter: packageEvidence,
              maxFileBytes: 64 * 1024 ** 2,
            }
          : {},
      )
      const rootPkg = manifests.get('package.json')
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
      for (const dir of pkg.dirs) {
        for (const [subPath, bytes] of manifests) {
          const fullPath = `${dir}/${subPath}`
          if (subPath !== 'package.json' && directPaths.has(fullPath)) {
            continue
          }
          kept += bytes.length
          if (outputs.size >= 10_000 || kept > 128 * 1024 ** 2) {
            throw new Error('Production package files exceed 10,000 files or 128 MiB.')
          }
          outputs.set(fullPath, bytes)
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

  await Promise.all(Array.from({ length: Math.min(groups.size, 6) }, worker))
  if (rootManifest) {
    outputs.set(rootManifest.path, rootManifest.bytes)
  }
  const entries = [...outputs.entries()]
    .toSorted(([a], [b]) => pathCollator.compare(a, b))
    .map(([path, bytes]) => ({ path, bytes }))
  if (entries.length === 0) {
    throw new Error(`No production ${manager} packages found.`)
  }
  log(`Scanning ${String(entries.length)} verified ${manager} package files`, 67)
  return packTar(entries)
}
