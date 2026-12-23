import {
  identityOfPurl,
  normalizedVersion,
  packageKey,
} from '../../../packages/matching/src/package-identity.ts'
/*
 * The files a report reads, checked against each other: the image bundle the action wrote, the
 * scanner results the caller supplies for that bundle, the caller's source evidence, and the
 * declared services of the scope. A file that breaks its contract throws a ContractError, which
 * fails the step. Data that is valid but does not fit the build, such as results for another
 * commit, becomes a Reason that withholds publication instead.
 */
import { coverageOf, incompleteImages } from '../../../shared/coverage.ts'
import type { Coverage } from '../../../shared/coverage.ts'
import { array, fields, number, oneOf, optional, string } from '../../../shared/json.ts'

const SHA = /^[0-9a-f]{40}$/u
const DIGEST = /^sha256:[0-9a-f]{64}$/u
const SERVICE = /^[a-z0-9][a-z0-9._-]*$/u
const SCOPE = /^[a-z0-9][a-z0-9._-]{0,62}$/u
const MAX_TEXT = 200
// A backslash, or a path part that would leave the repository or name it twice.
const UNSAFE_PATH = /\\|(?:^|\/)\.\.?(?:\/|$)|^\/|\/$|\/\//u

/** A broken input contract: the step fails with this message. */
class ContractError extends Error {
  public constructor(message: string) {
    super(message)
    this.name = 'ContractError'
  }
}

type ReasonCode =
  | 'missing-services'
  | 'unexpected-services'
  | 'stale-bundle'
  | 'inventory-incomplete'
  | 'stale-findings'
  | 'findings-incomplete'
  | 'matching-failed'
  | 'stale-evidence'
  | 'source-unavailable'
  | 'dependabot-permission'
  | 'dependabot-rate-limited'
  | 'dependabot-interrupted'
  | 'dependabot-unavailable'
  | 'uncertain-results'
  | 'over-limit'
  | 'untrusted-event'
  | 'fork'
  | 'superseded-run'
  | 'not-default-branch'
  | 'build-not-current'
  | 'upload-unavailable'

/** Why a report can't be published, in bomscan's words, naming validated services and their gaps. */
interface Reason {
  readonly code: ReasonCode
  readonly message: string
}

/** One image of the bundle and the package keys its SBOM ships. */
interface BundleImage {
  readonly reference: string
  readonly service: string
  readonly digest: string
  readonly packages: ReadonlySet<string>
  /** Whether the SBOM is complete; null for unknown. */
  readonly coverage: Coverage | null
}

interface Bundle {
  readonly sha: string
  readonly images: readonly BundleImage[]
}

interface ScannerImage {
  readonly service: string
  readonly digest: string
  readonly status: 'complete' | 'failed'
  /** OSV-Scanner's JSON output for the image's SBOM. */
  readonly osv: unknown
}

interface ScannerResults {
  readonly sha: string
  readonly scanner: { readonly name: string; readonly version: string }
  readonly status: 'complete' | 'incomplete'
  readonly images: readonly ScannerImage[]
}

/** Where the caller says a package comes from at the build commit. */
interface SourceLocation {
  readonly path: string
  readonly line: number
  /** Text the line must contain, which also keeps the result's identity when the line moves. */
  readonly text: string
}

interface EvidenceEntry {
  readonly services: readonly string[]
  readonly ecosystem: string
  readonly name: string
  /** Versions the entry accounts for; null for any version. */
  readonly versions: readonly string[] | null
  readonly location: SourceLocation
  /** Manifests Dependabot reads for the same dependency, besides the location's file. */
  readonly manifests: readonly string[]
}

interface Evidence {
  readonly sha: string
  readonly packages: readonly EvidenceEntry[]
}

/** The key a package version has in an SBOM and in a scanner's output alike. */
function versionKey(ecosystem: string, name: string, version: string): string {
  return `${packageKey({ ecosystem, name })}\u0000${normalizedVersion(ecosystem, version)}`
}

function isControl(code: number): boolean {
  return code < 0x20 || code === 0x7f
}

/** Whether text holds a C0 control character or DEL. */
function hasControl(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    if (isControl(text.codePointAt(index) ?? 0)) {
      return true
    }
  }
  return false
}

/** Text with every control character a space, for messages and summaries. */
function plainText(text: string): string {
  let plain = ''
  for (let index = 0; index < text.length; index += 1) {
    plain += isControl(text.codePointAt(index) ?? 0) ? ' ' : text.charAt(index)
  }
  return plain
}

function within<Value>(what: string, read: () => Value): Value {
  try {
    return read()
  } catch (error) {
    if (error instanceof ContractError) {
      throw error
    }
    throw new ContractError(`${what}: ${error instanceof Error ? error.message : String(error)}`)
  }
}

function matching(value: unknown, pattern: RegExp, what: string): string {
  const text = string(value)
  if (!pattern.test(text)) {
    throw new ContractError(`${what} has an invalid format.`)
  }
  return text
}

function bounded(value: unknown, what: string): string {
  const text = string(value)
  if (text.trim() === '' || text.length > MAX_TEXT || hasControl(text)) {
    throw new ContractError(
      `${what} must be non-empty text of at most ${String(MAX_TEXT)} characters.`,
    )
  }
  return text
}

/** A repository-relative path that stays in the repository. */
function repositoryPath(value: unknown, what: string): string {
  const path = string(value)
  if (path === '' || path.length > 1024 || hasControl(path) || UNSAFE_PATH.test(path)) {
    throw new ContractError(`${what} must be a relative path inside the repository.`)
  }
  return path
}

function unique(values: readonly string[], what: string): readonly string[] {
  if (new Set(values).size !== values.length) {
    throw new ContractError(`${what} must not repeat a value.`)
  }
  return values
}

/** The declared services of the scope: a non-empty JSON array of unique service names. */
function parseServices(text: string): readonly string[] {
  return within('report-services', () => {
    const services = array(JSON.parse(text)).map((entry) =>
      matching(entry, SERVICE, 'A service name'),
    )
    if (services.length === 0) {
      throw new ContractError('report-services must name at least one service.')
    }
    return unique(services, 'report-services').toSorted()
  })
}

function parseScope(text: string): string {
  if (!SCOPE.test(text)) {
    throw new ContractError(
      'report-scope must be 1 to 63 lowercase letters, digits, dots, dashes or underscores.',
    )
  }
  return text
}

function componentKeys(sbom: unknown, keys: Set<string>): void {
  const pending = [...array(fields(sbom).get('components') ?? [])]
  for (let component = pending.pop(); component !== undefined; component = pending.pop()) {
    const data = fields(component)
    pending.push(...array(data.get('components') ?? []))
    const purl = data.get('purl')
    const identity = typeof purl === 'string' ? identityOfPurl(purl) : null
    if (identity === null) {
      continue
    }
    keys.add(versionKey(identity.ecosystem, identity.name, identity.version))
    // osv-sbom.jq gives a Debian component its source package's name and version, which OSV
    // reports, while its purl keeps the binary package's.
    const name = data.get('name')
    const version = data.get('version')
    if (typeof name === 'string' && typeof version === 'string') {
      keys.add(versionKey(identity.ecosystem, name, version))
    }
  }
}

/** The bomscan.sboms/v1 bundle the action wrote: its build and each image's package keys. */
function parseBundle(value: unknown): Bundle {
  return within('The image bundle', () => {
    const data = fields(value)
    if (data.get('schema') !== 'bomscan.sboms/v1') {
      throw new ContractError('The image bundle is not bomscan.sboms/v1.')
    }
    const images = array(data.get('images')).map((entry): BundleImage => {
      const image = fields(entry)
      const packages = new Set<string>()
      const sbom = image.get('sbom')
      if (fields(sbom).get('bomFormat') !== 'CycloneDX') {
        throw new ContractError('The bundle needs a CycloneDX SBOM for each image.')
      }
      componentKeys(sbom, packages)
      const digest = matching(image.get('digest'), DIGEST, 'An image digest')
      const reference = string(image.get('reference'))
      if (!reference.endsWith(`@${digest}`)) {
        throw new ContractError('The image reference and digest must agree.')
      }
      return {
        coverage: coverageOf(image.get('coverage')),
        digest,
        reference,
        packages,
        service: matching(image.get('service'), SERVICE, 'An image service'),
      }
    })
    unique(
      images.map((image) => image.service),
      'The bundle services',
    )
    return { images, sha: matching(fields(data.get('build')).get('sha'), SHA, 'build.sha') }
  })
}

/** The caller's bomscan.findings/v1 file: scanner results for each image of the bundle. */
function parseScannerResults(value: unknown): ScannerResults {
  return within('report-findings', () => {
    const data = fields(value)
    if (data.get('schema') !== 'bomscan.findings/v1') {
      throw new ContractError('report-findings is not bomscan.findings/v1.')
    }
    const scanner = fields(data.get('scanner'))
    const images = array(data.get('images')).map((entry): ScannerImage => {
      const image = fields(entry)
      const status = oneOf(image.get('status'), ['complete', 'failed'] as const)
      const osv = image.get('osv')
      if (status === 'complete') {
        for (const result of array(fields(osv).get('results'))) {
          for (const pkg of array(fields(result).get('packages'))) {
            const item = fields(pkg)
            const records = array(item.get('vulnerabilities') ?? [])
            const groups = array(item.get('groups') ?? [])
            if (records.length > 0 && groups.length === 0) {
              throw new ContractError('An advisory has no group in the supplied results.')
            }
            for (const group of groups) {
              bounded(array(fields(group).get('ids'))[0], 'Advisory identifier')
            }
          }
        }
      }
      return {
        digest: matching(image.get('digest'), DIGEST, 'An image digest'),
        osv: status === 'complete' ? osv : null,
        service: matching(image.get('service'), SERVICE, 'An image service'),
        status,
      }
    })
    unique(
      images.map((image) => image.service),
      'The services of report-findings',
    )
    return {
      images,
      scanner: {
        name: bounded(scanner.get('name'), 'scanner.name'),
        version: bounded(scanner.get('version'), 'scanner.version'),
      },
      sha: matching(fields(data.get('build')).get('sha'), SHA, 'build.sha'),
      status: oneOf(data.get('status'), ['complete', 'incomplete'] as const),
    }
  })
}

function parseLocation(value: unknown): SourceLocation {
  const data = fields(value)
  const line = number(data.get('line'))
  if (!Number.isInteger(line) || line < 1) {
    throw new ContractError('location.line must be a positive whole number.')
  }
  return {
    line,
    path: repositoryPath(data.get('path'), 'location.path'),
    text: bounded(data.get('text'), 'location.text'),
  }
}

/** The caller's bomscan.source-evidence/v1 file, each service checked against the scope. */
function parseEvidence(value: unknown, services: readonly string[]): Evidence {
  return within('report-evidence', () => {
    const data = fields(value)
    if (data.get('schema') !== 'bomscan.source-evidence/v1') {
      throw new ContractError('report-evidence is not bomscan.source-evidence/v1.')
    }
    const packages = array(data.get('packages')).map((entry): EvidenceEntry => {
      const item = fields(entry)
      // A service alone names no package, so every entry names one.
      const named = array(item.get('services')).map((service) =>
        matching(service, SERVICE, 'An evidence service'),
      )
      if (named.length === 0 || named.some((service) => !services.includes(service))) {
        throw new ContractError(
          'Each evidence entry must name one or more services of report-services.',
        )
      }
      return {
        ecosystem: bounded(item.get('ecosystem'), 'ecosystem'),
        location: parseLocation(item.get('location')),
        manifests: unique(
          array(item.get('manifests') ?? []).map((path) => repositoryPath(path, 'A manifest')),
          'manifests',
        ),
        name: bounded(item.get('name'), 'name'),
        services: unique(named, 'services').toSorted(),
        versions: optional(item.get('versions'), (versions) =>
          array(versions).map((version) => bounded(version, 'A version')),
        ),
      }
    })
    return { packages, sha: matching(fields(data.get('build')).get('sha'), SHA, 'build.sha') }
  })
}

/** Evidence with no entries, for a caller that supplies none: no result then has a location. */
function noEvidence(sha: string): Evidence {
  return { packages: [], sha }
}

/**
 * Why the bundle, the scanner results and the evidence can't describe the declared scope at the
 * build commit, or nothing when they do.
 */
function consistencyReasons(
  buildSha: string,
  services: readonly string[],
  bundle: Bundle,
  results: ScannerResults,
  evidence: Evidence,
): Reason[] {
  const reasons: Reason[] = []
  const shipped = bundle.images.map((image) => image.service)
  const missing = services.filter((service) => !shipped.includes(service))
  const extra = shipped.filter((service) => !services.includes(service))
  if (missing.length > 0) {
    reasons.push({
      code: 'missing-services',
      message: `The bundle lacks ${String(missing.length)} declared service(s): ${missing.join(', ')}.`,
    })
  }
  if (extra.length > 0) {
    reasons.push({
      code: 'unexpected-services',
      message: `The bundle has ${String(extra.length)} service(s) report-services does not declare: ${extra.join(', ')}.`,
    })
  }
  if (bundle.sha !== buildSha) {
    reasons.push({ code: 'stale-bundle', message: 'The bundle was built from another commit.' })
  }
  const partial = incompleteImages(bundle.images)
  if (partial.length > 0) {
    reasons.push({
      code: 'inventory-incomplete',
      message: `The SBOM of ${String(partial.length)} image(s) is incomplete: ${partial.join(', ')}.`,
    })
  }
  const scanned = new Map(results.images.map((entry) => [entry.service, entry.digest]))
  const stale =
    results.sha !== bundle.sha ||
    bundle.images.some((image) => (scanned.get(image.service) ?? image.digest) !== image.digest)
  if (stale) {
    reasons.push({
      code: 'stale-findings',
      message: 'The scanner results name another commit or image digest than the bundle.',
    })
  }
  const unscanned = shipped.filter(
    (service) => !results.images.some((entry) => entry.service === service),
  )
  const unshipped = results.images
    .map((entry) => entry.service)
    .filter((service) => !shipped.includes(service))
  if (results.status !== 'complete' || unscanned.length > 0 || unshipped.length > 0) {
    reasons.push({
      code: 'findings-incomplete',
      message:
        results.status === 'complete'
          ? `The scanner results do not cover exactly the bundle's images (missing: ${unscanned.join(', ') || 'none'}; extra: ${unshipped.join(', ') || 'none'}).`
          : 'The scanner results are marked incomplete.',
    })
  }
  const failed = results.images.filter((entry) => entry.status === 'failed')
  if (failed.length > 0) {
    reasons.push({
      code: 'matching-failed',
      message: `Matching failed for ${failed.map((entry) => entry.service).join(', ')}.`,
    })
  }
  if (evidence.sha !== bundle.sha) {
    reasons.push({
      code: 'stale-evidence',
      message: 'The source evidence names another commit than the bundle.',
    })
  }
  return reasons
}

export {
  consistencyReasons,
  plainText,
  ContractError,
  noEvidence,
  parseBundle,
  parseEvidence,
  parseScannerResults,
  parseScope,
  parseServices,
  versionKey,
}
export type { Bundle, Evidence, EvidenceEntry, Reason, ScannerResults, SourceLocation }
