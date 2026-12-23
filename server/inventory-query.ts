import type { Scope } from '@visorian/bomscan-matching'

import {
  family,
  normalizedName,
  normalizedVersion,
  packageKey,
} from '../packages/matching/src/package-identity.ts'
import type { PackageIdentity } from '../packages/matching/src/package-identity.ts'
/*
 * Finds a package everywhere: in the lockfiles on each repository's default branch and in the
 * images of its newest build, with the versions each has. A query is a name, optionally followed by
 * `@` or a space and a version or a range. An exact version works for every ecosystem; a range
 * only for ecosystems whose versions follow SemVer (see version-range.ts), and a range that can't
 * be applied to any package of that name fails with a named error instead of finding nothing.
 */
import { isVersion, parseRange, RangeSyntaxError } from '../packages/matching/src/version-range.ts'
import { SettingsError } from './settings-error.ts'

/** Ecosystems whose versions follow SemVer, so a range can order them. */
const RANGE_ECOSYSTEMS = new Set(['npm', 'Go', 'crates.io', 'Node.js'])
const LEADING_V = /^v/u
const WHITESPACE = /\s/u
const collator = new Intl.Collator('en')

type SearchErrorCode = 'EmptyQuery' | 'RangeSyntaxError' | 'UnsupportedRange'

/** A query the search refuses, named by `code`. */
class SearchError extends SettingsError {
  public readonly code: SearchErrorCode

  public constructor(code: SearchErrorCode, message: string) {
    super(message)
    this.name = code
    this.code = code
  }
}

interface SearchQuery {
  readonly name: string
  /** The version or range after the name, or null for every version. */
  readonly version: string | null
  readonly kind: 'any' | 'exact' | 'range'
}

interface HitVersion {
  readonly version: string
  /** Runtime or dev in a lockfile; null in an image, or for the repository's own packages. */
  readonly scope: Scope | null
  readonly advisories: readonly string[]
}

interface SearchHit {
  readonly repository: string
  readonly kind: 'lockfile' | 'image'
  /** The lockfile's path, or the image's service. */
  readonly path: string
  /** The branch head commit for a lockfile, the image reference for an image. */
  readonly at: string | null
  readonly ecosystem: string
  readonly name: string
  readonly versions: readonly HitVersion[]
}

interface SearchResult {
  readonly query: SearchQuery
  readonly hits: readonly SearchHit[]
  /** Ecosystems or versions the range couldn't be applied to, and why. */
  readonly skipped: readonly { readonly ecosystem: string; readonly reason: string }[]
}

/** Reads `name`, `name@version`, `@scope/name@range` or `name <range>`. */
function parseQuery(text: string): SearchQuery {
  const trimmed = text.trim()
  const space = trimmed.search(WHITESPACE)
  const first = space === -1 ? trimmed : trimmed.slice(0, space)
  // A scoped name starts with @, so a version follows the last @ of the first word.
  const at = first.lastIndexOf('@')
  let name = first
  let version: string | null = space === -1 ? null : trimmed.slice(space).trim()
  if (at > 0) {
    name = first.slice(0, at)
    version = trimmed.slice(at + 1).trim()
  }
  if (name === '') {
    throw new SearchError('EmptyQuery', 'Enter a package name, optionally with a version or range.')
  }
  if (version === null || version === '') {
    return { kind: 'any', name, version: null }
  }
  return { kind: isVersion(version) ? 'exact' : 'range', name, version }
}

interface Candidate {
  readonly repository: string
  readonly kind: 'lockfile' | 'image'
  readonly path: string
  readonly at: string | null
  readonly identity: PackageIdentity
  readonly scope: Scope | null
}

function sameVersion(ecosystem: string, left: string, right: string): boolean {
  const [a, b] = [normalizedVersion(ecosystem, left), normalizedVersion(ecosystem, right)]
  return a === b || a.replace(LEADING_V, '') === b.replace(LEADING_V, '')
}

interface Filtered<T> {
  readonly kept: readonly T[]
  readonly skipped: SearchResult['skipped']
}

function filterCandidates<T extends Candidate>(
  query: SearchQuery,
  available: readonly T[],
): Filtered<T> {
  const candidates = available.filter(
    ({ identity }) =>
      normalizedName(identity.ecosystem, identity.name) ===
      normalizedName(identity.ecosystem, query.name),
  )
  const { version } = query
  if (version === null) {
    return { kept: candidates, skipped: [] }
  }
  if (query.kind === 'exact') {
    return {
      kept: candidates.filter((candidate) =>
        sameVersion(candidate.identity.ecosystem, candidate.identity.version, version),
      ),
      skipped: [],
    }
  }
  let test: (value: string) => boolean | null
  try {
    test = parseRange(version)
  } catch (error) {
    if (error instanceof RangeSyntaxError) {
      throw new SearchError('RangeSyntaxError', error.message)
    }
    throw error
  }
  const unordered = new Map<string, number>()
  const unsupported = new Set<string>()
  const kept = candidates.filter((candidate) => {
    const ecosystem = family(candidate.identity.ecosystem)
    if (!RANGE_ECOSYSTEMS.has(ecosystem)) {
      unsupported.add(ecosystem)
      return false
    }
    const holds = test(candidate.identity.version)
    if (holds === null) {
      unordered.set(ecosystem, (unordered.get(ecosystem) ?? 0) + 1)
      return false
    }
    return holds
  })
  const supported = candidates.some((candidate) =>
    RANGE_ECOSYSTEMS.has(family(candidate.identity.ecosystem)),
  )
  if (!supported && unsupported.size > 0) {
    throw new SearchError(
      'UnsupportedRange',
      `${query.name} is only stored in ${[...unsupported].toSorted().join(', ')}, whose version order bomscan doesn't apply ranges to. Ranges work for ${[...RANGE_ECOSYSTEMS].join(', ')}; search an exact version instead.`,
    )
  }
  return {
    kept,
    skipped: [
      ...[...unsupported].toSorted().map((ecosystem) => ({
        ecosystem,
        reason: 'bomscan applies ranges only to SemVer ecosystems',
      })),
      ...[...unordered].map(([ecosystem, count]) => ({
        ecosystem,
        reason: `${count} stored ${count === 1 ? 'version is' : 'versions are'} not SemVer`,
      })),
    ],
  }
}

/** Groups matching candidates by where they are, each with its versions and their advisories. */
function hitsOf<T extends Candidate>(
  candidates: readonly T[],
  advisoriesFor: (candidate: T) => readonly string[],
): SearchHit[] {
  const grouped = new Map<
    string,
    { hit: Omit<SearchHit, 'versions'>; versions: Map<string, HitVersion> }
  >()
  for (const candidate of candidates) {
    const { identity } = candidate
    const key = [candidate.repository, candidate.kind, candidate.path, packageKey(identity)].join(
      '\u0000',
    )
    const entry = grouped.get(key) ?? {
      hit: {
        at: candidate.at,
        ecosystem: identity.ecosystem,
        kind: candidate.kind,
        name: identity.name,
        path: candidate.path,
        repository: candidate.repository,
      },
      versions: new Map<string, HitVersion>(),
    }
    const known = entry.versions.get(identity.version)
    entry.versions.set(identity.version, {
      version: identity.version,
      advisories: advisoriesFor(candidate),
      scope: known?.scope === 'runtime' ? 'runtime' : (candidate.scope ?? known?.scope ?? null),
    })
    grouped.set(key, entry)
  }
  const hits = [...grouped.values()].map(({ hit, versions }): SearchHit => ({
    at: hit.at,
    ecosystem: hit.ecosystem,
    kind: hit.kind,
    name: hit.name,
    path: hit.path,
    repository: hit.repository,
    versions: [...versions.values()].toSorted((left, right) =>
      collator.compare(left.version, right.version),
    ),
  }))
  return hits.toSorted(
    (left, right) =>
      collator.compare(left.repository, right.repository) ||
      collator.compare(left.kind, right.kind) ||
      collator.compare(left.path, right.path) ||
      collator.compare(left.ecosystem, right.ecosystem),
  )
}

export { filterCandidates, hitsOf, parseQuery }
export type { Candidate, SearchResult }
