/*
 * One report run of the image-sbom action: read the bundle, the caller's scanner results and
 * source evidence, compare them with every Dependabot alert, write the summary, the details and,
 * when the report is complete and eligible, the SARIF file, then publish it in complementary mode.
 *
 * Exit status: 0 for a preview, a publication and a withheld report, each with its decision in the
 * outputs; 1 for a broken input contract and for an upload GitHub rejected.
 */
import { appendFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { parse } from '../../../shared/json.ts'
import {
  consistencyReasons,
  ContractError,
  noEvidence,
  parseBundle,
  parseEvidence,
  parseScannerResults,
  parseScope,
  parseServices,
} from './contract.ts'
import type { Reason } from './contract.ts'
import { gitHub } from './github.ts'
import type { Publisher } from './github.ts'
import { publish, trust, UploadRejected } from './publish.ts'
import { category, sarifOf } from './sarif.ts'
import { select } from './select.ts'
import type { AlertsRead, VerifiedEntry } from './select.ts'
import { commitReason, verifyEvidence } from './source.ts'
import { summaryOf } from './summary.ts'
import type { Disposition } from './summary.ts'

const SHA = /^[0-9a-f]{40}$/u
const REPOSITORY = /^[\w.-]+\/[\w.-]+$/u

type Env = Readonly<Record<string, string | undefined>>

/** What a run gives back to the step: its outputs and exit status. */
interface RunResult {
  /** A workflow command for the log, which the entry point prints. */
  readonly annotation: string | null
  readonly exitCode: number
  readonly outputs: Readonly<Record<string, string>>
}

/** Stand-ins for GitHub, for tests; a run otherwise talks to the runner's API with its token. */
interface Services {
  readonly alerts?: () => Promise<AlertsRead>
  readonly publisher?: Publisher
}

function required(env: Env, name: string): string {
  const value = env[name] ?? ''
  if (value === '') {
    throw new ContractError(`${name} is required when reporting is on.`)
  }
  return value
}

function readJson(path: string, what: string): unknown {
  try {
    return parse(readFileSync(path, 'utf8'))
  } catch {
    throw new ContractError(`${what} is not a readable JSON file.`)
  }
}

/** A workflow command's message, encoded so it can't end the command or start another. */
function command(kind: 'notice' | 'warning' | 'error', message: string): string {
  const encoded = message.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A')
  return `::${kind} title=Bomscan report::${encoded}`
}

/** An environment value, with empty as unset. */
function optionalEnv(env: Env, name: string): string | null {
  const value = env[name] ?? ''
  return value === '' ? null : value
}

function positive(env: Env, name: string, fallback: number): number {
  const value = Number(optionalEnv(env, name) ?? fallback)
  return Number.isInteger(value) && value > 0 ? value : fallback
}

/** Publishes a complete report when the run may, else says why not. */
async function complementary(
  sarif: string,
  env: Env,
  buildSha: string,
  publisher: Publisher,
): Promise<{
  readonly disposition: Disposition
  readonly id: string
  readonly reasons: readonly Reason[]
  readonly rejection: string | null
}> {
  const trusted = await trust(
    {
      buildSha,
      eventName: env['GITHUB_EVENT_NAME'] ?? '',
      ref: env['GITHUB_REF'] ?? '',
      runId: env['GITHUB_RUN_ID'] ?? '',
      sha: env['GITHUB_SHA'] ?? '',
    },
    publisher,
  )
  if (trusted.ref === null) {
    return { disposition: 'withheld', id: '', reasons: trusted.reasons, rejection: null }
  }
  try {
    const published = await publish(sarif, trusted.ref, buildSha, publisher, {
      attempts: positive(env, 'BOMSCAN_REPORT_POLL_ATTEMPTS', 24),
      intervalMs: positive(env, 'BOMSCAN_REPORT_POLL_MS', 5000),
    })
    return { disposition: published.disposition, id: published.id, reasons: [], rejection: null }
  } catch (error) {
    if (!(error instanceof UploadRejected)) {
      throw error
    }
    return { disposition: 'rejected', id: '', reasons: [], rejection: error.message }
  }
}

async function runReport(env: Env, services: Services = {}): Promise<RunResult> {
  const mode = env['REPORT']
  if (mode !== 'preview' && mode !== 'complementary') {
    throw new ContractError('report must be off, preview or complementary.')
  }
  const buildSha = required(env, 'BUILD_SHA')
  if (!SHA.test(buildSha)) {
    throw new ContractError('build-sha must be a full commit SHA.')
  }
  const repository = required(env, 'GITHUB_REPOSITORY')
  if (!REPOSITORY.test(repository)) {
    throw new ContractError('GITHUB_REPOSITORY must be owner/name.')
  }
  const declared = parseServices(required(env, 'REPORT_SERVICES'))
  const scope = parseScope(optionalEnv(env, 'REPORT_SCOPE') ?? 'images')
  const bundle = parseBundle(readJson(required(env, 'BUNDLE'), 'The image bundle'))
  const results = parseScannerResults(readJson(required(env, 'REPORT_FINDINGS'), 'report-findings'))
  const evidencePath = env['REPORT_EVIDENCE'] ?? ''
  const evidence =
    evidencePath === ''
      ? noEvidence(bundle.sha)
      : parseEvidence(readJson(evidencePath, 'report-evidence'), declared)
  const output = join(required(env, 'RUNNER_TEMP'), 'bomscan-report')
  rmSync(output, { force: true, recursive: true })
  mkdirSync(output, { recursive: true })

  const reasons: Reason[] = consistencyReasons(buildSha, declared, bundle, results, evidence)
  const root = optionalEnv(env, 'SOURCE_ROOT') ?? '.'
  const missingCommit = commitReason(root, buildSha)
  let verified: VerifiedEntry[]
  if (missingCommit === null) {
    verified = verifyEvidence(root, buildSha, evidence)
  } else {
    reasons.push(missingCommit)
    verified = evidence.packages.map((entry) => ({
      entry,
      verified: false,
      why: 'the checkout lacks the build commit',
    }))
  }
  const github = gitHub(
    optionalEnv(env, 'GITHUB_API_URL') ?? 'https://api.github.com',
    repository,
    env['REPORT_TOKEN'] ?? '',
    env['GITHUB_REPOSITORY_ID'] ?? '',
    env['GITHUB_WORKFLOW_REF'] ?? '',
  )
  const alerts = await (services.alerts ?? github.dependabotAlerts)()
  const selection = select({ alerts, bundle, evidence: verified, reasons, results })

  const finalReasons = [...selection.reasons]
  let disposition: Disposition = selection.publishable ? 'would-publish' : 'withheld'
  let sarifPath = ''
  let sarifId = ''
  let rejection: string | null = null
  if (selection.publishable) {
    const sarif = sarifOf(selection.groups, scope, results.scanner)
    sarifPath = join(output, 'bomscan.sarif')
    writeFileSync(sarifPath, sarif)
    if (mode === 'complementary') {
      const outcome = await complementary(sarif, env, buildSha, services.publisher ?? github)
      finalReasons.push(...outcome.reasons)
      ;({ disposition, rejection } = outcome)
      sarifId = outcome.id
    }
  }

  const details = join(output, 'details.json')
  writeFileSync(
    details,
    `${JSON.stringify(
      {
        category: category(scope),
        complete: selection.complete,
        counts: selection.counts,
        disposition,
        groups: selection.groups,
        limit: selection.limit,
        mode,
        reasons: finalReasons,
        schema: 'bomscan.report/v1',
        scope,
        unknownCoverage: selection.unknownCoverage,
      },
      null,
      2,
    )}\n`,
  )
  const summaryFile = env['GITHUB_STEP_SUMMARY'] ?? ''
  if (summaryFile !== '') {
    appendFileSync(
      summaryFile,
      summaryOf({ disposition, mode, reasons: finalReasons, rejection, scope, selection }),
    )
  }
  const annotations: Readonly<Partial<Record<Disposition, string>>> = {
    processing: command(
      'warning',
      'GitHub had not finished processing the upload; this run does not confirm the publication.',
    ),
    rejected: command(
      'error',
      'GitHub rejected the upload; nothing was published. The job summary says why.',
    ),
    withheld: command(
      mode === 'preview' ? 'notice' : 'warning',
      `Publication withheld: ${finalReasons.map((reason) => reason.code).join(', ')}. The job summary says why.`,
    ),
  }
  return {
    annotation: annotations[disposition] ?? null,
    exitCode: disposition === 'rejected' ? 1 : 0,
    outputs: {
      'report-complete': String(selection.complete),
      'report-decision': disposition,
      'report-details': details,
      'report-path': sarifPath,
      'report-reasons': finalReasons.map((reason) => reason.code).join(','),
      'report-results': String(selection.counts.candidates),
      'sarif-id': sarifId,
    },
  }
}

export { command, runReport }
export type { RunResult }
