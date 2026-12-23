import { parseRange, RangeSyntaxError } from '../../packages/matching/src/version-range.ts'
import { fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { packageAt, registryPin } from './javascript-npm.ts'

const VERSION = /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/u
// Corepack's hash describes the pnpm package, not the standalone Linux executable.
const MANAGER =
  /^pnpm@(?<version>[^+]+)(?:\+sha(?:224\.[\da-f]{56}|256\.[\da-f]{64}|384\.[\da-f]{96}|512\.[\da-f]{128}))?$/u

export function pnpmVersion(files: ReadonlyMap<string, Uint8Array>): string | undefined {
  if (!files.has('pnpm-lock.yaml')) {
    return undefined
  }
  const manifest = packageAt(files, 'package.json')
  const manager = manifest.get('packageManager')
  const engine = optional(manifest.get('engines'), fields)?.get('pnpm')
  if (manager === undefined) {
    return typeof engine === 'string' && VERSION.test(engine) ? engine : undefined
  }
  const version =
    typeof manager === 'string' ? MANAGER.exec(manager)?.groups?.['version'] : undefined
  if (version === undefined || !VERSION.test(version)) {
    return undefined
  }
  if (engine === undefined) {
    return version
  }
  try {
    return typeof engine === 'string' && parseRange(engine)(version) === true ? version : undefined
  } catch (error) {
    if (error instanceof RangeSyntaxError) {
      return undefined
    }
    throw error
  }
}

export async function pnpmTool(
  version: string,
  distribution: 'standalone' | 'cli' = 'standalone',
): Promise<Uint8Array<ArrayBuffer>> {
  const tool = distribution === 'cli' ? 'pnpm' : '@pnpm/exe.linux-arm64-musl'
  if (!VERSION.test(version)) {
    throw new Error('Expected an exact pnpm version.')
  }
  const response = await fetch(`https://registry.npmjs.org/${tool}/${version}`, {
    credentials: 'omit',
    redirect: 'error',
  })
  if (!response.ok) {
    throw new Error(`The npm registry returned ${String(response.status)} for ${tool}@${version}.`)
  }
  const release = fields(parse(await response.text()))
  if (release.get('name') !== tool || release.get('version') !== version) {
    throw new Error(`Expected registry metadata for ${tool}@${version}.`)
  }
  const dist = fields(release.get('dist'))
  return await download(registryPin(tool, version, string(dist.get('integrity'))))
}
