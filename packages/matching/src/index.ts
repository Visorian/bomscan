/* The public API of @visorian/bomscan-matching. */
export { firstFix } from './fixed-versions.ts'
export type { FixedIn } from './fixed-versions.ts'
export { matchPackages, OSV_SCANNER_VERSION } from './match.ts'
export type {
  ImageInput,
  LockfileInput,
  MatchInput,
  MatchResult,
  UnmatchedComponent,
} from './match.ts'
export {
  extractNodeRuntimes,
  parseMitreCve,
  parseOpenJsFeed,
  parseSecurityWgIndex,
} from './node-advisories.ts'
export type { NodeAdvisory } from './node-advisories.ts'
export { findingKey } from './osv-findings.ts'
export type {
  AffectedRange,
  Finding,
  FindingLocation,
  PackageIdentity,
  RangeEvent,
  Scope,
  Severity,
} from './osv-findings.ts'
export { normalizeSbomForOsv } from './osv-sbom.ts'
