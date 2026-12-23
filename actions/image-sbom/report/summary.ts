/*
 * The Actions job summary of a report. Every value from an input or an advisory is escaped for
 * Markdown and HTML and cut to a bounded length, and the whole summary stays below a fixed size,
 * so a hostile package name or summary can neither inject markup nor exhaust the summary limit.
 */
import { plainText } from './contract.ts'
import type { Reason } from './contract.ts'
import { category } from './sarif.ts'
import type { Group, Outcome, Selection } from './select.ts'

const MAX_BYTES = 64 * 1024
const MAX_CELL = 160
const MARKDOWN = /[\\`*_{}[\]|~#!]/gu
const ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;' }

/** What happened, or would happen, to the report. */
type Disposition = 'would-publish' | 'withheld' | 'published' | 'processing' | 'rejected'

/** Plain text safe in a Markdown table cell: no markup, links, line breaks or pipes. */
function escape(text: string, limit = MAX_CELL): string {
  const plain = plainText(text).replaceAll(/\s+/gu, ' ').trim()
  const cut = plain.length > limit ? `${plain.slice(0, limit - 1)}…` : plain
  return cut
    .replaceAll(/[&<>]/gu, (character) => ENTITIES[character] ?? character)
    .replaceAll(MARKDOWN, (character) => `\\${character}`)
    .replaceAll('://', String.raw`:\/\/`)
}

const OUTCOMES: Readonly<Record<Outcome, string>> = {
  candidate: 'Candidate',
  covered: 'Dependabot reports it',
  dismissed: 'Dismissed in Dependabot',
  uncertain: 'Uncertain, summary only',
}

function row(group: Group): string {
  const source =
    group.location === null
      ? 'none'
      : `${escape(group.location.path)}:${String(group.location.line)}`
  const alerts =
    group.alerts.length > 0
      ? ` Alerts: ${group.alerts.map((n) => `#${String(n)}`).join(', ')}.`
      : ''
  return `| ${OUTCOMES[group.outcome]} | ${escape(group.advisory)} (${group.severity}) | ${escape(`${group.name} (${group.ecosystem})`)} | ${escape(group.versions.join(', '))} | ${escape(group.services.join(', '))} | ${source} | ${escape(group.detail, 400)}${alerts} |`
}

function headline(
  disposition: Disposition,
  selection: Selection,
  scope: string,
  mode: string,
): string {
  const results = String(selection.counts.candidates)
  // The scope is validated to letters, digits and . _ -, so the code span needs no escaping.
  const where = `code scanning category \`${category(scope)}\``
  const headlines: Readonly<Record<Disposition, string>> = {
    processing: `Uploaded ${results} result(s) to ${where}. GitHub had not finished processing the upload when the step ended, so this run does not confirm the publication.`,
    published: `Published ${results} result(s) to ${where}, and GitHub processed the upload.`,
    rejected:
      'GitHub rejected the upload, so nothing was published and the earlier results of the category stay as they were.',
    withheld:
      mode === 'preview'
        ? 'A complementary run would withhold publication and upload nothing.'
        : 'Publication withheld. Nothing was uploaded, and the earlier results of the category stay as they were.',
    'would-publish':
      selection.counts.candidates === 0
        ? `The comparison is complete and finds no candidates. A complementary run would upload an empty report to ${where}, which closes the category's earlier results.`
        : `The comparison is complete. A complementary run would publish ${results} result(s) to ${where}.`,
  }
  return headlines[disposition]
}

interface SummaryInput {
  readonly mode: 'preview' | 'complementary'
  readonly scope: string
  readonly selection: Selection
  readonly reasons: readonly Reason[]
  readonly disposition: Disposition
  /** GitHub's reason for rejecting an upload. */
  readonly rejection: string | null
}

function summaryOf({
  disposition,
  mode,
  reasons,
  rejection,
  scope,
  selection,
}: SummaryInput): string {
  const { counts } = selection
  const lines = [
    `## Bomscan findings ${mode === 'preview' ? 'preview' : 'report'}`,
    '',
    headline(disposition, selection, scope, mode),
    ...(rejection === null ? [] : ['', escape(rejection, 800)]),
    '',
    '| Shipped high and critical findings, grouped by fix | Count |',
    '| --- | ---: |',
    `| All groups | ${String(counts.groups)} |`,
    `| Dependabot already reports them | ${String(counts.covered)} |`,
    `| Dismissed in Dependabot | ${String(counts.dismissed)} |`,
    `| Uncertain, shown here only | ${String(counts.uncertain)} |`,
    `| Candidate results, limit ${String(selection.limit)} | ${String(counts.candidates)} |`,
    '',
    counts.alerts === null
      ? 'The Dependabot alerts could not all be read, so nothing was compared with them.'
      : `Compared with ${String(counts.alerts)} Dependabot alert(s) of every state.`,
    '',
    `Below high severity, kept in bomscan: ${String(counts.belowThreshold.medium)} medium, ${String(counts.belowThreshold.low)} low, ${String(counts.belowThreshold.unknown)} unknown. Package versions with findings that no image ships: ${String(counts.notShipped)}.`,
    '',
    'Candidates are not new alerts. GitHub decides after an upload which candidates open new code scanning alerts and which match alerts it already has.',
  ]
  if (selection.unknownCoverage.length > 0) {
    lines.push(
      '',
      `The bundle does not say whether the SBOM of these images is complete, so findings can be missing: ${escape(selection.unknownCoverage.join(', '), 600)}.`,
    )
  }
  if (reasons.length > 0) {
    lines.push(
      '',
      '### Why publication is withheld',
      '',
      ...reasons.map((reason) => `- ${escape(reason.message, 600)} (\`${reason.code}\`)`),
    )
  }
  if (selection.groups.length > 0) {
    lines.push(
      '',
      '### Groups',
      '',
      '| Outcome | Advisory | Package | Versions | Services | Source | Detail |',
      '| --- | --- | --- | --- | --- | --- | --- |',
    )
  }
  let size = Buffer.byteLength(lines.join('\n'))
  let shown = 0
  for (const group of selection.groups) {
    const line = row(group)
    size += Buffer.byteLength(line) + 1
    if (size > MAX_BYTES - 512) {
      break
    }
    lines.push(line)
    shown += 1
  }
  if (shown < selection.groups.length) {
    lines.push(
      '',
      `${String(selection.groups.length - shown)} more group(s) are not shown here; the details file lists every group.`,
    )
  }
  return `${lines.join('\n')}\n`
}

export { escape, summaryOf }
export type { Disposition }
