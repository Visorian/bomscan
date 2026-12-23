import { firstFix } from '../../packages/matching/src/fixed-versions.ts'
import { findingKey, findingsOf } from '../../packages/matching/src/osv-findings.ts'
import type { Finding } from '../../packages/matching/src/osv-findings.ts'
import type { FeedFinding } from '../../shared/findings-model.ts'
import { array, fields, string } from '../../shared/json.ts'
import type { Remediation, RemediationState } from '../../shared/remediation-model.ts'
import type { BuildLog } from '../pilot/messages.ts'
import type { Match, ScanRequest } from './scan.ts'

const CONCURRENCY = 32
export const UNAVAILABLE = 'OSV matched this package, but advisory details could not be loaded.'

interface Advisory {
  readonly aliases: string[]
  readonly record: unknown
}

async function advisory(
  id: string,
  signal: AbortSignal,
  request: ScanRequest,
): Promise<Advisory | null> {
  try {
    const response = await request(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
      credentials: 'omit',
      signal,
    })
    if (!response.ok) {
      return null
    }
    const record: unknown = await response.json()
    const data = fields(record)
    if (data.get('id') !== id || array(data.get('affected')).length === 0) {
      return null
    }
    return { record, aliases: array(data.get('aliases') ?? []).map((alias) => string(alias)) }
  } catch {
    signal.throwIfAborted()
    return null
  }
}

// The same vulnerability can match a package under more than one database's ID.
// Group by shared aliases only within each matched package version.
function groupsOf(match: Match, records: ReadonlyMap<string, Advisory>) {
  const byAlias = new Map<string, { ids: string[]; aliases: Set<string> }>()
  for (const id of new Set(match.advisories)) {
    const names = [id, ...(records.get(id)?.aliases ?? [])]
    const joined = new Set(names.map((name) => byAlias.get(name)))
    const ids: string[] = []
    const aliases = new Set(names)
    for (const existing of joined) {
      if (existing) {
        ids.push(...existing.ids)
        for (const alias of existing.aliases) {
          aliases.add(alias)
        }
      }
    }
    ids.push(id)
    const group = { ids, aliases }
    for (const name of aliases) {
      byAlias.set(name, group)
    }
  }
  return new Set(byAlias.values())
}

function remediation(finding: Finding, complete: boolean): Remediation {
  const fix = firstFix(finding)
  let state: RemediationState = 'unknown'
  let target: string | null = null
  let summary = UNAVAILABLE
  if (complete) {
    if (fix.state === 'available') {
      state = 'fix-published'
      target = fix.version
      summary = `OSV lists ${target} as fixed. Compatibility with your project has not been checked.`
    } else {
      state = fix.state === 'none' ? 'no-fix' : 'unknown'
      summary = fix.reason
    }
  }
  const files = new Set(
    finding.locations.map((location) => (location.kind === 'lockfile' ? location.path : null)),
  )
  return {
    state,
    workflow: null,
    steps: [...files].map((lockfile) => ({
      state,
      summary,
      target,
      source: 'OSV',
      lockfile,
      command: null,
      snippet: null,
      chains: [],
      branch: null,
      plannedAt: null,
    })),
  }
}

function findings(
  repository: string,
  match: Match,
  records: ReadonlyMap<string, Advisory>,
): FeedFinding[] {
  const locations = match.locations ?? []
  const source = locations[0] ?? { kind: 'lockfile', path: '', scope: null }
  const entries: FeedFinding[] = []
  for (const { ids, aliases } of groupsOf(match, records)) {
    const details = ids.flatMap((id) => {
      const detail = records.get(id)
      return detail ? [detail.record] : []
    })
    // Adapt querybatch's IDs and OSV records to the shared scanner parser. The
    // browser already collected all locations before deduplicating the queries.
    const parse = (vulnerabilities: unknown[]): Finding[] => {
      const pkg = { package: match, vulnerabilities, groups: [{ ids, aliases: [...aliases] }] }
      return findingsOf({ results: [{ source, packages: [pkg] }] }, () => source)
    }
    let parsed: Finding[]
    let complete = ids.length === details.length
    try {
      parsed = parse(details)
    } catch {
      complete = false
      parsed = parse([])
    }
    for (const record of parsed) {
      const found = { ...record, locations, purl: match.purl ?? null }
      entries.push({
        ...found,
        repository,
        key: `${repository} ${findingKey(found)}`,
        branch: null,
        ignored: null,
        summary: complete ? found.summary : UNAVAILABLE,
        remediation: remediation(found, complete),
      })
    }
  }
  return entries
}

/** Fetch each advisory once per scan, retaining the original matches if detail requests fail. */
export async function directFindings(
  repository: string,
  matches: readonly Match[],
  signal: AbortSignal,
  progress: BuildLog,
  request: ScanRequest = fetch,
): Promise<FeedFinding[]> {
  signal.throwIfAborted()
  const ids = new Set(matches.flatMap((match) => match.advisories))
  const pending = ids.values()
  const records = new Map<string, Advisory>()
  let completed = 0
  async function worker(): Promise<void> {
    for (const id of pending) {
      signal.throwIfAborted()
      // oxlint-disable-next-line no-await-in-loop -- Keep each worker to one in-flight request.
      const detail = await advisory(id, signal, request)
      signal.throwIfAborted()
      if (detail) {
        records.set(id, detail)
      }
      completed += 1
      progress(
        `Reading OSV advisories (${completed} of ${ids.size})`,
        94 + (4 * completed) / ids.size,
      )
    }
  }
  await Promise.all(Array.from({ length: Math.min(ids.size, CONCURRENCY) }, worker))
  signal.throwIfAborted()
  return matches.flatMap((match) => findings(repository, match, records))
}
