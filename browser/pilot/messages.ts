import type { FindingLocation } from '../../shared/osv-findings.ts'

export interface Inventory {
  artifact: File
  sbom?: File
  components?: number
  scope: string
  /** Dependencies declared in a lockfile must not count as shipped in an artifact. */
  declarations?: Map<string, FindingLocation[]>
  skipped?: number
}

export interface BuildResult {
  outputs: Inventory[]
  sha: string
}

export type BuildMessage = { log: string } | { approval: string } | { error: string } | BuildResult
