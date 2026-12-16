/*
 * A finding's read-only remediation as `GET /api/findings` answers it, and its parser. bomscan
 * changes nothing on GitHub; it shows the command or snippet a person can run, and why there is
 * none when no supported fix exists.
 */
import { array, fields, number, optional, string } from './json.ts'

/**
 * - `fixed-on-branch`: the default branch dropped the version since the scanned build.
 * - `security-branch`: the shared workflow's `security-fixes/bun` branch already drops it.
 * - `fixable`: Bun's plan fixes it inside every dependent's range.
 * - `fix-published`: OSV lists a fixed version; whether it fits the ranges isn't checked.
 * - `blocked`: a dependent's range or a manifest keeps the fixed version out.
 * - `no-fix`: no fixed version is published.
 * - `image`: the image's OS package database or base image brings the package, not a lockfile.
 * - `bundled`: a binary or package inside the image bundles it, such as a Go module or a NuGet
 *   package, so only a new release of that component changes it.
 * - `unknown`: bomscan can't tell, with the reason.
 */
const remediationStates = [
  'fixed-on-branch',
  'security-branch',
  'fixable',
  'fix-published',
  'blocked',
  'no-fix',
  'image',
  'bundled',
  'unknown',
] as const

type RemediationState = (typeof remediationStates)[number]

/** A branch or build that already carries the fix. */
interface RemediationBranch {
  readonly label: string
  readonly commit: string
  readonly url: string
}

/** The remediation for one place a finding occurs: a lockfile, or the image. */
interface RemediationStep {
  readonly state: RemediationState
  /** The lockfile path, or null for the image. */
  readonly lockfile: string | null
  readonly summary: string
  /** A shell command to run from the repository root; null when none is supported. */
  readonly command: string | null
  /** A package.json snippet, such as `overrides`, when that is the supported action. */
  readonly snippet: string | null
  /** The version the fix moves to. */
  readonly target: string | null
  /** For a blocked package, each chain from a workspace manifest through a blocker to it. */
  readonly chains: readonly (readonly string[])[]
  readonly branch: RemediationBranch | null
  /** Where the classification comes from, such as `bun audit fix 1.4.4` or `OSV`. */
  readonly source: string
  /** When Bun's plan was made; null for OSV's data. */
  readonly plannedAt: number | null
}

interface Remediation {
  /** The primary state: the step that is hardest to resolve. */
  readonly state: RemediationState
  readonly steps: readonly RemediationStep[]
  /** Whether the repository runs the shared bun security fixes workflow, for bun.lock findings. */
  readonly workflow: string | null
}

function stateOf(value: unknown): RemediationState {
  const found = remediationStates.find((state) => state === value)
  if (found === undefined) {
    throw new TypeError('Invalid remediation state.')
  }
  return found
}

function stepOf(value: unknown): RemediationStep {
  const data = fields(value)
  return {
    branch: optional(data.get('branch'), (entry) => {
      const branch = fields(entry)
      return {
        commit: string(branch.get('commit')),
        label: string(branch.get('label')),
        url: string(branch.get('url')),
      }
    }),
    chains: array(data.get('chains')).map((chain) => array(chain).map((link) => string(link))),
    command: optional(data.get('command'), string),
    lockfile: optional(data.get('lockfile'), string),
    plannedAt: optional(data.get('plannedAt'), number),
    snippet: optional(data.get('snippet'), string),
    source: string(data.get('source')),
    state: stateOf(data.get('state')),
    summary: string(data.get('summary')),
    target: optional(data.get('target'), string),
  }
}

function parseRemediation(value: unknown): Remediation {
  const data = fields(value)
  return {
    state: stateOf(data.get('state')),
    steps: array(data.get('steps')).map((entry) => stepOf(entry)),
    workflow: optional(data.get('workflow'), string),
  }
}

export { parseRemediation, remediationStates }
export type { Remediation, RemediationBranch, RemediationState, RemediationStep }
