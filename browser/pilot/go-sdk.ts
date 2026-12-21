import { array, fields, string } from '../../shared/json.ts'

const version = /^1\.\d+\.\d+$/u
const goImage =
  /^(?:docker\.io\/)?(?:library\/)?golang:(1\.\d+(?:\.\d+)?)(?:-[\w.-]+)?(?:@sha256:[a-f0-9]{64})?$/u
const pin = /^go(?=1\.)/u
const release = /^1\.\d+(?:\.\d+)?$/u
const imageVersion = /^ENV GOLANG_VERSION=(1\.\d+\.\d+)$/mu
const modulePath = /^\s*module\s+["`]?([^`"\s]+)["`]?\s*(?:\/\/.*)?$/mu
const majorSuffix = /\/(v[2-9]\d*|v1\d+)$/u
const gopkgSuffix = /\.(v\d+)(?:-unstable)?$/u
const nonDigits = /\D/gu

function moduleMajor(mod?: Uint8Array): string | undefined {
  const path = mod && modulePath.exec(new TextDecoder().decode(mod))?.[1]
  if (path === undefined) {
    return undefined
  }
  // Go recognizes dotted major versions only on gopkg.in.
  return (path.startsWith('gopkg.in/') ? gopkgSuffix : majorSuffix).exec(path)?.[1]
}

export function matchesModule(tag: string, mod?: Uint8Array): boolean {
  const major = moduleMajor(mod)
  return major === undefined
    ? tag.startsWith('v0.') || tag.startsWith('v1.')
    : tag.startsWith(`${major}.`)
}

// For an untagged shallow checkout Go uses the main module's major.
// The native explicit-output shim instead stamps v0 for every major.
export function checkoutVersion(
  sha: string,
  time: string,
  mod: Uint8Array | undefined,
  implicitOutput: boolean,
  tag?: string,
): string {
  // The shim uses git describe directly. A native implicit build ignores
  // tags whose major version doesn't match the module path.
  if (tag !== undefined && (!implicitOutput || matchesModule(tag, mod))) {
    return tag
  }
  const major = implicitOutput ? moduleMajor(mod) : undefined
  const timestamp = time.replaceAll(nonDigits, '')
  if (timestamp.length !== 14) {
    throw new Error('Invalid Git commit timestamp.')
  }
  return `${major ?? 'v0'}.0.0-${timestamp}-${sha.slice(0, 12)}`
}

export async function inventorySDK(
  builder: string,
  log: (message: string) => void,
): Promise<string> {
  const { dockerLibraryManifest } = await import('./nginx-report.ts')
  const report = await dockerLibraryManifest(builder, log)
  const sdk = imageVersion.exec(report.amd64)?.[1]
  if (report.image !== 'golang' || sdk === undefined) {
    throw new Error(`Could not verify the builder Go version for ${builder}.`)
  }
  return sdk
}

/** The builder's SDK takes precedence over version files for a host build. */
export function requestedSDK(
  files: ReadonlyMap<string, Uint8Array>,
  builder?: string,
): string | undefined {
  if (builder !== undefined) {
    return goImage.exec(builder)?.[1]
  }
  const bytes = files.get('.go-version')
  const desired = bytes ? new TextDecoder().decode(bytes).trim().replace(pin, '') : ''
  return release.test(desired) ? desired : undefined
}

export function selectSDK(
  data: unknown,
  desired?: string,
): { version: string; directory: string; missing: boolean } {
  const manifest = fields(data)
  const primary = string(manifest.get('default'))
  const versions = array(manifest.get('versions')).map((v) => string(v))
  if (!versions.includes(primary) || !versions.every((v) => version.test(v))) {
    throw new Error('Invalid Go SDK manifest.')
  }
  // An exact release never rolls forward silently. For a minor tag, use the
  // newest available patch on that line and report the actual SDK to the user.
  const selected =
    desired === undefined
      ? primary
      : versions
          .filter((v) => v === desired || v.startsWith(`${desired}.`))
          .toSorted((a, b) => Number(b.split('.').at(-1)) - Number(a.split('.').at(-1)))[0]
  const actual = selected ?? primary
  return {
    version: actual,
    directory: actual === primary ? './' : `./go/${actual}/`,
    missing: selected === undefined,
  }
}

export interface GoRevision {
  sha: string
  time: string
  tag: string
  modified: boolean
}
