import type { FindingLocation } from '../../packages/matching/src/osv-findings.ts'
import type { WorkspaceOption } from './pnpm-workspace.ts'

export interface Inventory {
  artifact: File
  sbom?: File
  components?: number
  scope: string
  /** Dependencies declared in a lockfile must not count as shipped in an artifact. */
  declarations?: Map<string, FindingLocation[]>
  skipped?: number
  partial?: boolean
}

export interface BuildResult {
  outputs: Inventory[]
  /** Scans that failed before producing an artifact. */
  warnings?: string[]
  sha: string
  workspace?: string
}

/** Milestones reflect completed work. Reserve the last 15% for SBOM import,
 * OSV lookups and saving. A plain log message leaves the bar where it is. */
export type BuildLog = (message: string, percent?: number) => void

export type BuildMessage =
  | { log: string; percent?: number }
  | { approval: string }
  | { workspaces: WorkspaceOption[] }
  | { error: string }
  | BuildResult
