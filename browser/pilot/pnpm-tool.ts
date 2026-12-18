import { fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { packageAt, registryPin } from './javascript-npm.ts'

const tool = '@pnpm/exe.linux-arm64-musl'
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
  let version = engine
  if (manager !== undefined) {
    version = typeof manager === 'string' ? MANAGER.exec(manager)?.groups?.['version'] : undefined
    if (engine !== undefined && engine !== version) {
      return undefined
    }
  }
  return typeof version === 'string' && VERSION.test(version) ? version : undefined
}

export async function pnpmTool(version: string): Promise<Uint8Array<ArrayBuffer>> {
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
