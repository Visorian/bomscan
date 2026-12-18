/*
 * Matches Node.js runtime binaries (`pkg:generic/node@<version>`) found in container image SBOMs
 * against Node.js core advisories. OSV-Scanner gives `pkg:generic/*` components no ecosystem, so
 * it never queries OSV for them. This module reads the historical index from nodejs/security-wg
 * and supplements it with recent Node.js CVEs from the OpenJS Foundation CNA RSS feed and MITRE's
 * CVE Services API so newly published advisories match immediately even before security-wg merges
 * its index update.
 */
import { array, fields, parse, string } from '../shared/json.ts'
import { advisoryUrl } from '../shared/osv-findings.ts'
import type {
  AffectedRange,
  Finding,
  FindingLocation,
  RangeEvent,
  Severity,
} from '../shared/osv-findings.ts'
import { compareVersions } from '../shared/version-range.ts'
import { NODE_ECOSYSTEM, nodeRuntimeVersion } from './package-identity.ts'

const SECURITY_WG_URL =
  'https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json'
const OPENJS_FEED_URL = 'https://cna.openjsf.org/feed.xml'
const MITRE_CVE_BASE_URL = 'https://cveawg.mitre.org/api/cve/'

const CACHE_TTL_MS = 60 * 60 * 1000
const FAILURE_TTL_MS = 60 * 1000
const REQUEST_TIMEOUT_MS = 30_000
const MAX_FEED_BYTES = 16 * 1024 * 1024
const CVE_CONCURRENCY = 6

const NODE_PACKAGE = 'node'
const LEADING_V = /^v/iu
const CVE_ID = /^CVE-\d{4}-\d+$/u
const OPENJS_NODE_GUID = /^(?<cve>CVE-\d{4}-\d+)::node$/u
const CDATA = /^<!\[CDATA\[(?<inner>[\s\S]*)\]\]>$/u

const JOINED_OPERATOR = /(?<operator><=|>=|<|>|=|\^|~)\s+/gu
const SEPARATORS = /[\s,]+/u
const COMPARATOR = /^(?<operator><=|>=|<|>|=|\^|~)?(?<bound>.+)$/u
const WILDCARD_SEGMENT = /^(?:x|\*)$/iu
const DIGITS = /^(?:0|[1-9]\d*)$/u
const PRERELEASE = /^[\da-z-]+(?:\.[\da-z-]+)*$/iu
const BUILD_META = /^[\da-z-]+(?:\.[\da-z-]+)*$/iu
const ASCII_UPPER = /[A-Z]/gu
const EXACT_VERSION = /^v?(?<core>\d+\.\d+\.\d+(?:-[\da-z][\da-z.-]*)?(?:\+[\da-z.-]+)?)$/iu

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  low: 1,
  medium: 2,
  unknown: 0,
}

const SEVERITY_NAMES: Readonly<Record<string, Severity>> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  LOW: 'low',
  MEDIUM: 'medium',
  MODERATE: 'medium',
}

const SCORE_LEVELS = { critical: 9, high: 7, medium: 4 }

type VersionPredicate = (version: string) => boolean

/** One Node.js core vulnerability record normalized for version matching. */
interface NodeAdvisory {
  readonly advisory: string
  readonly ids: readonly string[]
  readonly cves: readonly string[]
  readonly severity: Severity
  readonly summary: string
  readonly fixed: readonly string[]
  readonly soleFix: string | null
  readonly ranges: readonly AffectedRange[] | null
  readonly url: string
  readonly matches: VersionPredicate
}

/** Provides Node.js core advisories for matching; defaults to the cached live feeds. */
type NodeAdvisorySource = (signal?: AbortSignal) => Promise<readonly NodeAdvisory[]>

/** A Node.js runtime component found in one image SBOM. */
interface NodeRuntime {
  readonly service: string
  readonly purl: string
  readonly version: string
  readonly rawVersion: string
}

interface ParsedBound {
  readonly parts: readonly number[]
  readonly prerelease: string
  readonly wildcard: boolean
}

function isObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function firstNonEmpty(candidates: readonly unknown[], fallback: string): string {
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      return firstLine(candidate)
    }
  }
  return fallback
}

function caretEnd(parts: readonly number[]): string {
  const [major = 0, minor = 0, patch = 0] = parts
  if (major > 0 || parts.length <= 1) {
    return `${major + 1}.0.0`
  }
  if (minor > 0 || parts.length === 2) {
    return `0.${minor + 1}.0`
  }
  return `0.0.${patch + 1}`
}

function firstLine(value: string): string {
  const trimmed = value.trim()
  const end = trimmed.indexOf('\n')
  return end === -1 ? trimmed : trimmed.slice(0, end).trim()
}

function compareSemver(left: string, right: string): number {
  return compareVersions(left, right) ?? 0
}

function uniqueSortedVersions(versions: readonly string[]): string[] {
  return [...new Set(versions)]
    .filter((version) => version !== '0.0.0' && compareVersions(version, version) !== null)
    .toSorted(compareSemver)
}

function scoreSeverity(score: number): Severity {
  if (score >= SCORE_LEVELS.critical) {
    return 'critical'
  }
  if (score >= SCORE_LEVELS.high) {
    return 'high'
  }
  return score >= SCORE_LEVELS.medium ? 'medium' : 'low'
}

function parseSeverityName(value: unknown): Severity {
  return typeof value === 'string'
    ? (SEVERITY_NAMES[value.trim().toUpperCase()] ?? 'unknown')
    : 'unknown'
}

function parseBound(raw: string): ParsedBound | null {
  const cleaned = raw.trim().replace(LEADING_V, '')
  if (cleaned === '') {
    return null
  }
  const plus = cleaned.indexOf('+')
  if (plus !== -1 && !BUILD_META.test(cleaned.slice(plus + 1))) {
    return null
  }
  const withoutBuild = plus === -1 ? cleaned : cleaned.slice(0, plus)
  const dash = withoutBuild.indexOf('-')
  const core = dash === -1 ? withoutBuild : withoutBuild.slice(0, dash)
  const prerelease = dash === -1 ? '' : withoutBuild.slice(dash + 1)
  const rawSegments = core.split('.')
  if (rawSegments.length > 3) {
    return null
  }
  const parts: number[] = []
  let wildcard = false
  for (const segment of rawSegments) {
    if (WILDCARD_SEGMENT.test(segment)) {
      wildcard = true
      continue
    }
    if (wildcard || !DIGITS.test(segment)) {
      return null
    }
    parts.push(Number(segment))
  }
  if (
    (parts.length === 0 && !wildcard) ||
    (dash !== -1 &&
      (prerelease === '' || wildcard || parts.length < 3 || !PRERELEASE.test(prerelease)))
  ) {
    return null
  }
  const bound: ParsedBound = { parts, prerelease, wildcard }
  if (parts.length > 0 && compareVersions(floorVersion(bound), floorVersion(bound)) === null) {
    return null
  }
  return bound
}

function floorVersion(bound: ParsedBound): string {
  const [major = 0, minor = 0, patch = 0] = bound.parts
  const base = `${major}.${minor}.${patch}`
  return bound.prerelease === '' ? base : `${base}-${bound.prerelease}`
}

function nextSlotVersion(parts: readonly number[]): string | null {
  if (parts.length === 1) {
    return `${(parts[0] ?? 0) + 1}.0.0`
  }
  if (parts.length === 2) {
    return `${parts[0] ?? 0}.${(parts[1] ?? 0) + 1}.0`
  }
  return null
}

function caretCeiling(parts: readonly number[]): string {
  const [major = 0, minor = 0, patch = 0] = parts
  if (major > 0 || parts.length <= 1) {
    return `${major + 1}.0.0-0`
  }
  if (minor > 0 || parts.length === 2) {
    return `0.${minor + 1}.0-0`
  }
  return `0.0.${patch + 1}-0`
}

function tildeCeiling(parts: readonly number[]): string {
  const [major = 0, minor = 0] = parts
  return parts.length <= 1 ? `${major + 1}.0.0-0` : `${major}.${minor + 1}.0-0`
}

function comparatorPredicate(token: string, bareAsCaret: boolean): VersionPredicate | null {
  if (WILDCARD_SEGMENT.test(token)) {
    return () => true
  }
  const match = COMPARATOR.exec(token)?.groups
  const operator = match?.['operator'] ?? ''
  const rawBound = match?.['bound'] ?? ''
  const bound = parseBound(rawBound)
  if (bound === null) {
    return null
  }
  if (bound.parts.length === 0) {
    return () => true
  }
  const floor = floorVersion(bound)
  const partial = bound.wildcard || bound.parts.length < 3
  const next = nextSlotVersion(bound.parts)

  if (operator === '^' || (operator === '' && bareAsCaret && !partial)) {
    const ceiling = caretCeiling(bound.parts)
    return (version) => compareSemver(version, floor) >= 0 && compareSemver(version, ceiling) < 0
  }
  if (operator === '~') {
    const ceiling = tildeCeiling(bound.parts)
    return (version) => compareSemver(version, floor) >= 0 && compareSemver(version, ceiling) < 0
  }
  if (operator === '' || operator === '=') {
    if (partial && next !== null) {
      const ceiling = `${next}-0`
      return (version) => compareSemver(version, floor) >= 0 && compareSemver(version, ceiling) < 0
    }
    return (version) => compareSemver(version, floor) === 0
  }
  if (operator === '>=') {
    return (version) => compareSemver(version, floor) >= 0
  }
  if (operator === '<') {
    const boundStr = partial ? `${floor}-0` : floor
    return (version) => compareSemver(version, boundStr) < 0
  }
  if (operator === '<=') {
    if (partial && next !== null) {
      const ceiling = `${next}-0`
      return (version) => compareSemver(version, ceiling) < 0
    }
    return (version) => compareSemver(version, floor) <= 0
  }
  if (operator === '>') {
    if (partial && next !== null) {
      return (version) => compareSemver(version, next) >= 0
    }
    return (version) => compareSemver(version, floor) > 0
  }
  return null
}

/** Compiles a Node.js security-wg range expression (`22.x || 24.x`, `<= 10`, `^22.23.4`, etc.). */
function compileNodeRange(expression: string, bareAsCaret = false): VersionPredicate | null {
  const trimmed = expression.trim()
  if (trimmed === '') {
    return null
  }
  const sets: VersionPredicate[][] = []
  for (const rawSet of trimmed.split('||')) {
    const tokens = rawSet
      .trim()
      .replaceAll(JOINED_OPERATOR, '$<operator>')
      .split(SEPARATORS)
      .filter((part) => part !== '')
    if (tokens.length === 0) {
      return null
    }
    const checks: VersionPredicate[] = []
    for (const token of tokens) {
      const check = comparatorPredicate(token, bareAsCaret)
      if (check === null) {
        return null
      }
      checks.push(check)
    }
    sets.push(checks)
  }
  return (version) => {
    if (compareVersions(version, version) === null) {
      return false
    }
    return sets.some((checks) => checks.every((check) => check(version)))
  }
}

interface BranchInterval {
  readonly start: string
  readonly end: string
  readonly fixedEnd: boolean
}

function parseBranchInterval(rawSet: string): BranchInterval | null {
  const tokens = rawSet
    .trim()
    .replaceAll(JOINED_OPERATOR, '$<operator>')
    .split(SEPARATORS)
    .filter((part) => part !== '')
  if (tokens.length === 1) {
    const [token = ''] = tokens
    const match = COMPARATOR.exec(token)?.groups
    const operator = match?.['operator'] ?? ''
    const bound = parseBound(match?.['bound'] ?? '')
    if (bound === null || bound.parts.length === 0) {
      return null
    }
    if (operator === '' && (bound.wildcard || bound.parts.length < 3)) {
      const next = nextSlotVersion(bound.parts)
      return next === null ? null : { end: next, fixedEnd: false, start: floorVersion(bound) }
    }
    if (operator === '^') {
      return { end: caretEnd(bound.parts), fixedEnd: false, start: floorVersion(bound) }
    }
    return null
  }
  if (tokens.length === 2) {
    const [first = '', second = ''] = tokens
    const left = COMPARATOR.exec(first)?.groups
    const right = COMPARATOR.exec(second)?.groups
    if (left?.['operator'] === '>=' && right?.['operator'] === '<') {
      const start = parseBound(left['bound'] ?? '')
      const end = parseBound(right['bound'] ?? '')
      if (start !== null && end !== null && start.parts.length > 0 && end.parts.length > 0) {
        return { end: floorVersion(end), fixedEnd: true, start: floorVersion(start) }
      }
    }
  }
  return null
}

function extractPatchedVersions(patched: string): string[] {
  const found: string[] = []
  for (const rawSet of patched.split('||')) {
    const tokens = rawSet
      .trim()
      .replaceAll(JOINED_OPERATOR, '$<operator>')
      .split(SEPARATORS)
      .filter((part) => part !== '')
    for (const token of tokens) {
      const match = COMPARATOR.exec(token)?.groups
      const operator = match?.['operator'] ?? ''
      if (operator === '^' || operator === '>=' || operator === '' || operator === '~') {
        const bound = parseBound(match?.['bound'] ?? '')
        if (bound !== null && bound.parts.length > 0) {
          found.push(floorVersion(bound))
        }
      }
    }
  }
  return uniqueSortedVersions(found)
}

function soleFixOf(ranges: readonly AffectedRange[] | null): string | null {
  if (ranges === null || ranges.length === 0) {
    return null
  }
  const fixes = ranges.map((events) => {
    const [first, second] = events
    return events.length === 2 && first?.kind === 'introduced' && second?.kind === 'fixed'
      ? second.version
      : null
  })
  const [first = null] = fixes
  return first !== null && fixes.every((candidate) => candidate === first) ? first : null
}

function indexEntryRanges(
  vulnerable: string,
  patchedVersions: readonly string[],
): { readonly ranges: AffectedRange[] | null; readonly extraFixed: readonly string[] } {
  const intervals: BranchInterval[] = []
  const extraFixed: string[] = []
  for (const rawSet of vulnerable.split('||')) {
    const interval = parseBranchInterval(rawSet)
    if (interval === null) {
      return { extraFixed, ranges: null }
    }
    intervals.push(interval)
    if (interval.fixedEnd) {
      extraFixed.push(interval.end)
    }
  }
  if (intervals.length === 0) {
    return { extraFixed, ranges: null }
  }
  const ranges: AffectedRange[] = []
  for (const interval of intervals) {
    const fix = patchedVersions.find(
      (candidate) =>
        compareSemver(candidate, interval.start) > 0 && compareSemver(candidate, interval.end) < 0,
    )
    if (fix !== undefined) {
      ranges.push([
        { kind: 'introduced', version: interval.start },
        { kind: 'fixed', version: fix },
      ])
    } else if (interval.fixedEnd) {
      ranges.push([
        { kind: 'introduced', version: interval.start },
        { kind: 'fixed', version: interval.end },
      ])
    } else {
      ranges.push([
        { kind: 'introduced', version: interval.start },
        { kind: 'limit', version: interval.end },
      ])
    }
  }
  return { extraFixed, ranges }
}

/** Parses `nodejs/security-wg/vuln/core/index.json` into normalized Node.js advisories. */
function parseSecurityWgIndex(raw: unknown): {
  readonly advisories: NodeAdvisory[]
  readonly coveredCves: Set<string>
} {
  if (!isObject(raw)) {
    throw new TypeError('Node.js security-wg index must be a JSON object.')
  }
  const entries = [...fields(raw)]
  if (entries.length === 0) {
    throw new Error('Node.js security-wg index is empty.')
  }
  const advisories: NodeAdvisory[] = []
  const coveredCves = new Set<string>()
  for (const [key, value] of entries) {
    const entry = fields(value)
    const vulnerableExpr = string(entry.get('vulnerable') ?? '')
    const patchedExpr = string(entry.get('patched') ?? '')
    const isVulnerable = compileNodeRange(vulnerableExpr, false)
    if (isVulnerable === null) {
      throw new Error(`Node.js security-wg entry ${key} has an unreadable vulnerable range.`)
    }
    const isPatched = patchedExpr.trim() === '' ? () => false : compileNodeRange(patchedExpr, true)
    if (isPatched === null) {
      throw new Error(`Node.js security-wg entry ${key} has an unreadable patched range.`)
    }
    const rawCves = entry.get('cve')
    const cves = Array.isArray(rawCves)
      ? [
          ...new Set(
            rawCves.filter((id): id is string => typeof id === 'string' && CVE_ID.test(id)),
          ),
        ]
      : []
    for (const cve of cves) {
      coveredCves.add(cve)
    }
    const advisory = cves[0] ?? `NODEJS-CORE-${key}`
    const ids = cves.length > 0 ? cves : [advisory]
    const patchedVersions = extractPatchedVersions(patchedExpr)
    const { extraFixed, ranges } = indexEntryRanges(vulnerableExpr, patchedVersions)
    const fixed = uniqueSortedVersions([...patchedVersions, ...extraFixed])
    advisories.push({
      advisory,
      cves,
      fixed,
      ids,
      matches: (version) => isVulnerable(version) && !isPatched(version),
      ranges,
      severity: parseSeverityName(entry.get('severity')),
      soleFix: soleFixOf(ranges),
      summary: firstNonEmpty([entry.get('description'), entry.get('overview')], advisory),
      url: advisoryUrl(advisory, NODE_ECOSYSTEM),
    })
  }
  return { advisories, coveredCves }
}

function unwrapXmlText(raw: string): string {
  const trimmed = raw.trim()
  const cdata = CDATA.exec(trimmed)?.groups?.['inner']
  return (cdata ?? trimmed).trim()
}

function nextOpenTagEnd(
  lower: string,
  tag: string,
  from: number,
): { readonly end: number; readonly selfClosing: boolean } | null {
  let index = from
  while (index < lower.length) {
    const open = lower.indexOf(tag, index)
    if (open === -1) {
      return null
    }
    const after = lower[open + tag.length]
    if (
      after === '>' ||
      after === ' ' ||
      after === '\t' ||
      after === '\n' ||
      after === '\r' ||
      after === '/'
    ) {
      const close = lower.indexOf('>', open + tag.length)
      return close === -1 ? null : { end: close + 1, selfClosing: lower[close - 1] === '/' }
    }
    index = open + tag.length
  }
  return null
}

function asciiLower(text: string): string {
  return text.replaceAll(ASCII_UPPER, (char) => char.toLowerCase())
}

/** Extracts unique `CVE-YYYY-NNNN` IDs for `::node` items from the OpenJS CNA RSS feed. */
function parseOpenJsFeed(xml: string): string[] {
  const lower = asciiLower(xml)
  if (nextOpenTagEnd(lower, '<rss', 0) === null || nextOpenTagEnd(lower, '<channel', 0) === null) {
    throw new Error('OpenJS CNA feed did not return an RSS document.')
  }
  const seen = new Set<string>()
  const cves: string[] = []
  const itemEndTag = '</item>'
  const guidEndTag = '</guid>'
  let cursor = 0
  for (;;) {
    const itemOpen = nextOpenTagEnd(lower, '<item', cursor)
    if (itemOpen === null) {
      break
    }
    if (itemOpen.selfClosing) {
      cursor = itemOpen.end
      continue
    }
    const itemClose = lower.indexOf(itemEndTag, itemOpen.end)
    if (itemClose === -1) {
      break
    }
    cursor = itemClose + itemEndTag.length
    const itemLower = lower.slice(itemOpen.end, itemClose)
    const guidOpen = nextOpenTagEnd(itemLower, '<guid', 0)
    if (guidOpen === null || guidOpen.selfClosing) {
      continue
    }
    const guidClose = itemLower.indexOf(guidEndTag, guidOpen.end)
    if (guidClose === -1) {
      continue
    }
    const guidRaw = xml.slice(itemOpen.end + guidOpen.end, itemOpen.end + guidClose)
    const cve = OPENJS_NODE_GUID.exec(unwrapXmlText(guidRaw))?.groups?.['cve']
    if (cve !== undefined && !seen.has(cve)) {
      seen.add(cve)
      cves.push(cve)
    }
  }
  return cves
}

function normalizeExactVersion(value: string): string | null {
  const trimmed = value.trim()
  if (trimmed === '0') {
    return '0.0.0'
  }
  const exact = EXACT_VERSION.exec(trimmed)?.groups?.['core']
  if (exact !== undefined) {
    return exact
  }
  const bound = parseBound(trimmed)
  return bound !== null && !bound.wildcard && bound.parts.length > 0 ? floorVersion(bound) : null
}

function startVersionOf(rawVersion: string, bound: ParsedBound | null): string | null {
  const lowered = rawVersion.trim().toLowerCase()
  if (lowered === '*' || lowered === 'unspecified' || bound?.parts.length === 0) {
    return '0.0.0'
  }
  if (bound !== null && bound.parts.length > 0) {
    return floorVersion(bound)
  }
  return null
}

function parseCveVersionEntry(entry: ReadonlyMap<string, unknown>): {
  readonly predicate: VersionPredicate
  readonly range: AffectedRange | null
  readonly fixed: string | null
} | null {
  const changes = entry.get('changes')
  if (Array.isArray(changes) && changes.length > 0) {
    return null
  }
  const rawVersion = entry.get('version')
  if (typeof rawVersion !== 'string' || rawVersion.trim() === '') {
    return null
  }
  const lessThan = entry.get('lessThan')
  const lessThanOrEqual = entry.get('lessThanOrEqual')
  const startBound = parseBound(rawVersion)
  const startVersion = startVersionOf(rawVersion, startBound)
  if (startVersion === null) {
    return null
  }

  if (typeof lessThan === 'string' && lessThan.trim() !== '') {
    const ltTrimmed = lessThan.trim()
    if (ltTrimmed === '*' || ltTrimmed.toLowerCase() === 'unspecified') {
      return {
        fixed: null,
        predicate: (version) => compareSemver(version, startVersion) >= 0,
        range: [{ kind: 'introduced', version: startVersion }],
      }
    }
    const fixed = normalizeExactVersion(ltTrimmed)
    if (fixed !== null) {
      return {
        fixed,
        predicate: (version) =>
          compareSemver(version, startVersion) >= 0 && compareSemver(version, fixed) < 0,
        range: [
          { kind: 'introduced', version: startVersion },
          { kind: 'fixed', version: fixed },
        ],
      }
    }
    return null
  }

  if (typeof lessThanOrEqual === 'string' && lessThanOrEqual.trim() !== '') {
    const lteTrimmed = lessThanOrEqual.trim()
    if (lteTrimmed === '*' || lteTrimmed.toLowerCase() === 'unspecified') {
      return {
        fixed: null,
        predicate: (version) => compareSemver(version, startVersion) >= 0,
        range: [{ kind: 'introduced', version: startVersion }],
      }
    }
    const lteBound = parseBound(lteTrimmed)
    if (lteBound !== null && (lteBound.wildcard || lteBound.parts.length < 3)) {
      const next = nextSlotVersion(lteBound.parts)
      if (next !== null) {
        const ceiling = `${next}-0`
        return {
          fixed: null,
          predicate: (version) =>
            compareSemver(version, startVersion) >= 0 && compareSemver(version, ceiling) < 0,
          range: [
            { kind: 'introduced', version: startVersion },
            { kind: 'limit', version: next },
          ],
        }
      }
    }
    const last = normalizeExactVersion(lteTrimmed)
    if (last !== null) {
      return {
        fixed: null,
        predicate: (version) =>
          compareSemver(version, startVersion) >= 0 && compareSemver(version, last) <= 0,
        range: [
          { kind: 'introduced', version: startVersion },
          { kind: 'last_affected', version: last },
        ],
      }
    }
    return null
  }

  if (startBound !== null && (startBound.wildcard || startBound.parts.length < 3)) {
    const next = nextSlotVersion(startBound.parts)
    if (next !== null) {
      const ceiling = `${next}-0`
      return {
        fixed: null,
        predicate: (version) =>
          compareSemver(version, startVersion) >= 0 && compareSemver(version, ceiling) < 0,
        range: [
          { kind: 'introduced', version: startVersion },
          { kind: 'limit', version: next },
        ],
      }
    }
  }
  const exact = normalizeExactVersion(rawVersion)
  if (exact === null) {
    return null
  }
  return {
    fixed: null,
    predicate: (version) => compareSemver(version, exact) === 0,
    range: [
      { kind: 'introduced', version: exact },
      { kind: 'last_affected', version: exact },
    ],
  }
}

function severityFromMetrics(metrics: readonly unknown[]): Severity {
  let best: Severity = 'unknown'
  const consider = (candidate: Severity): void => {
    if (SEVERITY_RANK[candidate] > SEVERITY_RANK[best]) {
      best = candidate
    }
  }
  for (const raw of metrics) {
    if (!isObject(raw)) {
      continue
    }
    const metric = fields(raw)
    for (const key of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']) {
      const cvss = metric.get(key)
      if (!isObject(cvss)) {
        continue
      }
      const data = fields(cvss)
      const named = parseSeverityName(data.get('baseSeverity'))
      if (named === 'unknown') {
        const score = data.get('baseScore')
        if (typeof score === 'number' && Number.isFinite(score)) {
          consider(scoreSeverity(score))
        }
      } else {
        consider(named)
      }
    }
  }
  return best
}

function isNodeAffected(affected: ReadonlyMap<string, unknown>): boolean {
  const vendor = affected.get('vendor')
  const product = affected.get('product')
  const vendorName = typeof vendor === 'string' ? vendor.trim().toLowerCase() : ''
  const productName = typeof product === 'string' ? product.trim().toLowerCase() : ''
  return (
    (vendorName === 'nodejs' || vendorName === 'node.js') &&
    (productName === 'node' || productName === 'node.js')
  )
}

/** Parses one MITRE CVE 5.1 record into a Node.js advisory, or null only if rejected. */
function parseMitreCve(raw: unknown, expectedId?: string): NodeAdvisory | null {
  const root = fields(raw)
  const metadata = fields(root.get('cveMetadata'))
  const state = metadata.get('state')
  if (state === 'REJECTED') {
    return null
  }
  const cveId = string(metadata.get('cveId') ?? expectedId ?? '')
  if (!CVE_ID.test(cveId)) {
    throw new Error(`MITRE CVE record has an invalid cveId: ${cveId}`)
  }
  if (expectedId !== undefined && cveId !== expectedId) {
    throw new Error(`MITRE CVE record returned ${cveId} for ${expectedId}.`)
  }
  const containers = fields(root.get('containers'))
  const cna = fields(containers.get('cna'))
  const affectedList = array(cna.get('affected') ?? [])
    .filter((entry) => isObject(entry))
    .map((entry) => fields(entry))
    .filter((entry) => isNodeAffected(entry))
  if (affectedList.length === 0) {
    throw new Error(`MITRE CVE record ${cveId} has no Node.js affected entry.`)
  }

  const blockPredicates: VersionPredicate[] = []
  const ranges: RangeEvent[][] = []
  let rangesComplete = true
  const fixed: string[] = []

  for (const affected of affectedList) {
    const defaultAffected = affected.get('defaultStatus') === 'affected'
    const versions = array(affected.get('versions') ?? [])
    const entryAffected: VersionPredicate[] = []
    const entryUnaffected: VersionPredicate[] = []
    for (const rawVersion of versions) {
      if (!isObject(rawVersion)) {
        throw new Error(`MITRE CVE record ${cveId} has a malformed Node.js version entry.`)
      }
      const entry = fields(rawVersion)
      const status = entry.get('status')
      const parsed = parseCveVersionEntry(entry)
      if (status === 'affected') {
        if (parsed === null) {
          throw new Error(`MITRE CVE record ${cveId} has an unreadable Node.js version range.`)
        }
        entryAffected.push(parsed.predicate)
        if (parsed.range === null) {
          rangesComplete = false
        } else {
          ranges.push([...parsed.range])
        }
        if (parsed.fixed !== null) {
          fixed.push(parsed.fixed)
        }
      } else if (status === 'unaffected') {
        if (parsed === null) {
          throw new Error(`MITRE CVE record ${cveId} has an unreadable Node.js unaffected range.`)
        }
        entryUnaffected.push(parsed.predicate)
        rangesComplete = false
      }
    }
    if (defaultAffected) {
      if (versions.length === 0) {
        ranges.push([{ kind: 'introduced', version: '0.0.0' }])
      } else {
        rangesComplete = false
      }
      blockPredicates.push((version) => !entryUnaffected.some((check) => check(version)))
    } else if (entryAffected.length > 0) {
      blockPredicates.push(
        (version) =>
          entryAffected.some((check) => check(version)) &&
          !entryUnaffected.some((check) => check(version)),
      )
    }
  }

  if (blockPredicates.length === 0) {
    throw new Error(`MITRE CVE record ${cveId} has no readable Node.js affected ranges.`)
  }

  const cnaMetrics = Array.isArray(cna.get('metrics')) ? array(cna.get('metrics')) : []
  const adpMetrics: unknown[] = Array.isArray(containers.get('adp'))
    ? array(containers.get('adp')).flatMap((entry): unknown[] => {
        if (!isObject(entry)) {
          return []
        }
        const metrics = fields(entry).get('metrics')
        return Array.isArray(metrics) ? array(metrics) : []
      })
    : []
  const severity = severityFromMetrics([...cnaMetrics, ...adpMetrics])

  const descriptions = Array.isArray(cna.get('descriptions')) ? array(cna.get('descriptions')) : []
  const englishDescription = descriptions
    .filter((entry) => isObject(entry))
    .map((entry) => fields(entry))
    .find((entry) => {
      const lang = entry.get('lang')
      return typeof lang === 'string' && lang.toLowerCase().startsWith('en')
    })
    ?.get('value')
  const summary = firstNonEmpty([cna.get('title'), englishDescription], cveId)

  const finalRanges = rangesComplete && ranges.length > 0 ? ranges : null
  const uniqueFixed = uniqueSortedVersions(fixed)

  return {
    advisory: cveId,
    cves: [cveId],
    fixed: uniqueFixed,
    ids: [cveId],
    matches: (version) =>
      compareVersions(version, version) !== null && blockPredicates.some((check) => check(version)),
    ranges: finalRanges,
    severity,
    soleFix: soleFixOf(finalRanges),
    summary,
    url: advisoryUrl(cveId, NODE_ECOSYSTEM),
  }
}

function requestSignal(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  return signal === undefined ? timeout : AbortSignal.any([signal, timeout])
}

async function readBoundedText(response: Response, url: string, limit: number): Promise<string> {
  const header = response.headers.get('content-length')
  if (header !== null) {
    const declared = Number(header)
    if (Number.isFinite(declared) && declared > limit) {
      await response.body?.cancel()
      throw new Error(`Node.js advisory feed ${url} exceeds ${limit} bytes.`)
    }
  }
  if (response.body === null) {
    return ''
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let total = 0
  let text = ''
  let exceeded = false
  try {
    for (;;) {
      // oxlint-disable-next-line no-await-in-loop -- Stream response chunks sequentially to enforce byte cap.
      const { done, value } = await reader.read()
      if (done) {
        break
      }
      total += value.byteLength
      if (total > limit) {
        exceeded = true
        break
      }
      text += decoder.decode(value, { stream: true })
    }
    if (exceeded) {
      await reader.cancel()
      throw new Error(`Node.js advisory feed ${url} exceeds ${limit} bytes.`)
    }
    return text + decoder.decode()
  } finally {
    reader.releaseLock()
  }
}

async function fetchText(
  request: typeof fetch,
  url: string,
  signal?: AbortSignal,
  maxBytes = MAX_FEED_BYTES,
): Promise<string> {
  const response = await request(url, { signal: requestSignal(signal) })
  if (!response.ok) {
    await response.body?.cancel()
    throw new Error(`Node.js advisory feed ${url} returned HTTP ${response.status}.`)
  }
  return await readBoundedText(response, url, maxBytes)
}

/**
 * Fetches Node.js core advisories from security-wg and supplements them with recent Node.js CVEs
 * published by the OpenJS CNA via MITRE's CVE API. Any network or parse failure throws so callers
 * never treat an unreadable feed as zero vulnerabilities.
 */
async function fetchNodeAdvisories(
  request: typeof fetch = fetch,
  signal?: AbortSignal,
  maxBytes = MAX_FEED_BYTES,
): Promise<NodeAdvisory[]> {
  const [indexText, feedXml] = await Promise.all([
    fetchText(request, SECURITY_WG_URL, signal, maxBytes),
    fetchText(request, OPENJS_FEED_URL, signal, maxBytes),
  ])
  const { advisories, coveredCves } = parseSecurityWgIndex(parse(indexText))
  const missingCves = parseOpenJsFeed(feedXml).filter((cve) => !coveredCves.has(cve))
  if (missingCves.length === 0) {
    return advisories
  }
  const supplemental = new Map<string, NodeAdvisory>()
  const pending = missingCves.values()
  const batchController = new AbortController()
  const batchSignal =
    signal === undefined
      ? batchController.signal
      : AbortSignal.any([signal, batchController.signal])
  const worker = async (): Promise<void> => {
    try {
      for (const cve of pending) {
        batchSignal.throwIfAborted()
        const url = `${MITRE_CVE_BASE_URL}${encodeURIComponent(cve)}`
        // oxlint-disable-next-line no-await-in-loop -- Bound concurrent CVE API requests per worker.
        const body = await fetchText(request, url, batchSignal, maxBytes)
        const parsed = parseMitreCve(parse(body), cve)
        if (parsed !== null) {
          supplemental.set(cve, parsed)
        }
      }
    } catch (error) {
      batchController.abort(error)
      throw error
    }
  }
  await Promise.all(Array.from({ length: Math.min(missingCves.length, CVE_CONCURRENCY) }, worker))
  return [
    ...advisories,
    ...missingCves.flatMap((cve) => {
      const found = supplemental.get(cve)
      return found === undefined ? [] : [found]
    }),
  ]
}

interface NodeAdvisoryCacheOptions {
  readonly load?: NodeAdvisorySource
  readonly now?: () => number
  readonly ttlMs?: number
  readonly failureTtlMs?: number
}

interface InFlightFetch {
  readonly controller: AbortController
  promise: Promise<readonly NodeAdvisory[]>
  waiters: number
}

function toError(value: unknown): Error {
  return value instanceof Error ? value : new Error(String(value))
}

async function ignoreRejection(promise: Promise<unknown>): Promise<void> {
  try {
    await promise
  } catch {
    // Callers observe the rejection directly; this only prevents unhandled rejections after abort.
  }
}

/**
 * Caches successful Node.js advisory fetches (1-hour TTL), deduplicates concurrent callers onto
 * one in-flight fetch, and caches non-abort failures briefly (60s) so an upstream outage fails
 * fast across repositories instead of multiplying timeouts while keeping strict-fail semantics.
 */
function createNodeAdvisoryCache(options: NodeAdvisoryCacheOptions = {}): NodeAdvisorySource {
  const load: NodeAdvisorySource =
    options.load ?? (async (signal) => await fetchNodeAdvisories(fetch, signal))
  const now = options.now ?? (() => Date.now())
  const ttlMs = options.ttlMs ?? CACHE_TTL_MS
  const failureTtlMs = options.failureTtlMs ?? FAILURE_TTL_MS

  let success: { readonly advisories: readonly NodeAdvisory[]; readonly expiresAt: number } | null =
    null
  let failure: { readonly error: unknown; readonly expiresAt: number } | null = null
  let inFlight: InFlightFetch | null = null

  const startFetch = (): InFlightFetch => {
    const controller = new AbortController()
    const started: InFlightFetch = {
      controller,
      promise: Promise.resolve([]),
      waiters: 0,
    }
    inFlight = started
    const run = async (): Promise<readonly NodeAdvisory[]> => {
      try {
        const advisories = await load(controller.signal)
        success = { advisories, expiresAt: now() + ttlMs }
        failure = null
        return advisories
      } catch (error) {
        if (!controller.signal.aborted) {
          failure = { error, expiresAt: now() + failureTtlMs }
        }
        throw error
      } finally {
        if (inFlight?.controller === controller) {
          inFlight = null
        }
      }
    }
    started.promise = run()
    void ignoreRejection(started.promise)
    return started
  }

  return async (signal?: AbortSignal): Promise<readonly NodeAdvisory[]> => {
    signal?.throwIfAborted()
    const current = now()
    if (success !== null && current < success.expiresAt) {
      return success.advisories
    }
    if (failure !== null && current < failure.expiresAt) {
      throw failure.error
    }
    const active = inFlight ?? startFetch()
    active.waiters += 1
    if (signal === undefined) {
      try {
        return await active.promise
      } finally {
        active.waiters -= 1
      }
    }
    let released = false
    const release = (): void => {
      if (released) {
        return
      }
      released = true
      active.waiters -= 1
    }
    const listeners: (() => void)[] = []
    const aborted = new Promise<never>((_resolve, reject) => {
      const onAbort = (): void => {
        release()
        if (active.waiters === 0) {
          if (inFlight === active) {
            inFlight = null
          }
          active.controller.abort(signal.reason)
        }
        reject(toError(signal.reason))
      }
      listeners.push(() => {
        signal.removeEventListener('abort', onAbort)
      })
      signal.addEventListener('abort', onAbort, { once: true })
    })
    try {
      return await Promise.race([active.promise, aborted])
    } finally {
      for (const detach of listeners) {
        detach()
      }
      release()
    }
  }
}

/** Cached live Node.js advisories (1-hour TTL, shared in-flight fetch, 60s failure backoff). */
const cachedNodeAdvisories = createNodeAdvisoryCache()

function collectNodeRuntimes(service: string, value: unknown, found: NodeRuntime[]): void {
  if (!Array.isArray(value)) {
    return
  }
  for (const entry of value) {
    if (!isObject(entry)) {
      continue
    }
    const component = fields(entry)
    const purl = component.get('purl')
    if (typeof purl === 'string') {
      const version = nodeRuntimeVersion(purl)
      if (version !== null) {
        const raw = component.get('version')
        found.push({
          purl,
          rawVersion: typeof raw === 'string' && raw !== '' ? raw : version,
          service,
          version,
        })
      }
    }
    collectNodeRuntimes(service, component.get('components'), found)
  }
}

/** Extracts every matchable Node.js runtime component from a repository's stored image SBOMs. */
function extractNodeRuntimes(
  images: readonly { readonly service: string; readonly sbom: unknown }[],
): NodeRuntime[] {
  const found: NodeRuntime[] = []
  for (const image of images) {
    if (!isObject(image.sbom)) {
      continue
    }
    collectNodeRuntimes(image.service, fields(image.sbom).get('components'), found)
  }
  return found
}

/** Matches extracted Node.js runtimes against advisories into Bomscan findings. */
function matchNodeRuntimes(
  runtimes: readonly NodeRuntime[],
  advisories: readonly NodeAdvisory[],
): Finding[] {
  const byVersion = new Map<string, { purl: string; services: Set<string> }>()
  for (const runtime of runtimes) {
    const existing = byVersion.get(runtime.version) ?? {
      purl: runtime.purl,
      services: new Set<string>(),
    }
    existing.services.add(runtime.service)
    byVersion.set(runtime.version, existing)
  }
  const findings: Finding[] = []
  for (const [version, group] of byVersion) {
    const locations: FindingLocation[] = [...group.services]
      .toSorted()
      .map((path) => ({ kind: 'image', path, scope: null }))
    for (const advisory of advisories) {
      if (!advisory.matches(version)) {
        continue
      }
      findings.push({
        advisory: advisory.advisory,
        cves: advisory.cves,
        ecosystem: NODE_ECOSYSTEM,
        fixed: advisory.fixed,
        ids: advisory.ids,
        locations,
        name: NODE_PACKAGE,
        purl: group.purl,
        ranges: advisory.ranges,
        severity: advisory.severity,
        soleFix: advisory.soleFix,
        summary: advisory.summary,
        url: advisory.url,
        version,
      })
    }
  }
  return findings
}

export {
  cachedNodeAdvisories,
  compileNodeRange,
  createNodeAdvisoryCache,
  extractNodeRuntimes,
  fetchNodeAdvisories,
  matchNodeRuntimes,
  MITRE_CVE_BASE_URL,
  OPENJS_FEED_URL,
  parseMitreCve,
  parseOpenJsFeed,
  parseSecurityWgIndex,
  SECURITY_WG_URL,
}
export type { NodeAdvisory, NodeAdvisoryCacheOptions, NodeAdvisorySource, NodeRuntime }
