/*
 * Prepares a CycloneDX SBOM for OSV-Scanner, whose CycloneDX reader takes a component's name,
 * version and purl distro as they are. OSV keys Debian advisories by source package, source
 * version and major release, and Go's standard library by a version without the `go` prefix Syft
 * records. Syft names the source package, and its version when it differs, in the purl's
 * `upstream` qualifier. All components, nested ones included, are normalized to match
 * `actions/image-sbom/osv-sbom.jq` so computed SBOMs and CI-published SBOMs give OSV-Scanner the
 * same input at every depth.
 */
import { fields } from '../shared/json.ts'

const ASCII_PERCENT = /%[0-7][0-9a-f]/giu
const UPSTREAM_QUALIFIER = /(?:^|&)upstream=(?<source>[^&]+)/u
const DEBIAN_DISTRO = /(?<prefix>(?:^|&)distro=debian-\d+)(?:\.\d+)+(?=&|$)/u
const LEADING_GO_VERSION = /^go(?=\d)/u
const STDLIB_PURL_GO_PREFIX = /^pkg:golang\/stdlib@go(?=\d)/u

function isJsonObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function percentDecode(text: string): string {
  return text.replaceAll(ASCII_PERCENT, (byte) =>
    String.fromCodePoint(Number.parseInt(byte.slice(1), 16)),
  )
}

function normalizeDebianFields(
  component: ReadonlyMap<string, unknown>,
  purl: string,
): { readonly name?: string; readonly purl?: string; readonly version?: string } | null {
  const hashIndex = purl.indexOf('#')
  const beforeFragment = hashIndex === -1 ? purl : purl.slice(0, hashIndex)
  const fragment = hashIndex === -1 ? '' : purl.slice(hashIndex)
  const queryIndex = beforeFragment.indexOf('?')
  if (queryIndex === -1) {
    return null
  }
  const base = beforeFragment.slice(0, queryIndex + 1)
  const query = beforeFragment.slice(queryIndex + 1)
  const nextQuery = query.replace(DEBIAN_DISTRO, '$<prefix>')
  const nextPurl = `${base}${nextQuery}${fragment}`

  const upstreamRaw = UPSTREAM_QUALIFIER.exec(query)?.groups?.['source']
  let nextName: string | null = null
  let nextVersion: string | null = null
  if (upstreamRaw !== undefined) {
    const decoded = percentDecode(upstreamRaw)
    const at = decoded.indexOf('@')
    const parsedName = at === -1 ? decoded : decoded.slice(0, at)
    const parsedVersion = at === -1 ? '' : decoded.slice(at + 1)
    if (parsedName !== '') {
      nextName = parsedName
    }
    if (parsedVersion !== '') {
      nextVersion = parsedVersion
    }
  }

  const purlChanged = nextPurl !== purl
  const nameUpdate = nextName !== null && nextName !== component.get('name') ? nextName : null
  const versionUpdate =
    nextVersion !== null && nextVersion !== component.get('version') ? nextVersion : null
  if (!purlChanged && nameUpdate === null && versionUpdate === null) {
    return null
  }
  return {
    ...(nameUpdate === null ? {} : { name: nameUpdate }),
    ...(purlChanged ? { purl: nextPurl } : {}),
    ...(versionUpdate === null ? {} : { version: versionUpdate }),
  }
}

function normalizeGoStdlibFields(
  component: ReadonlyMap<string, unknown>,
  purl: string,
): { readonly purl?: string; readonly version?: string } | null {
  const nextPurl = purl.replace(STDLIB_PURL_GO_PREFIX, 'pkg:golang/stdlib@')
  const version = component.get('version')
  const nextVersion =
    typeof version === 'string' ? version.replace(LEADING_GO_VERSION, '') : version
  if (nextPurl === purl && nextVersion === version) {
    return null
  }
  return {
    ...(nextPurl === purl ? {} : { purl: nextPurl }),
    ...(typeof nextVersion === 'string' && nextVersion !== version ? { version: nextVersion } : {}),
  }
}

function normalizeComponentsList(components: readonly unknown[]): readonly unknown[] {
  const normalized = components.map((entry) => normalizeComponent(entry))
  const changed = normalized.some((entry, index) => entry !== components[index])
  return changed ? normalized : components
}

function normalizeComponent(entry: unknown): unknown {
  if (!isJsonObject(entry)) {
    return entry
  }
  const component = fields(entry)
  const nested = component.get('components')
  const nextNested = Array.isArray(nested) ? normalizeComponentsList(nested) : nested
  const nestedChanged = nextNested !== nested

  const purl = component.get('purl')
  let updates: {
    readonly name?: string
    readonly purl?: string
    readonly version?: string
  } | null = null
  if (typeof purl === 'string') {
    if (purl.startsWith('pkg:deb/')) {
      updates = normalizeDebianFields(component, purl)
    } else if (purl.startsWith('pkg:golang/stdlib@')) {
      updates = normalizeGoStdlibFields(component, purl)
    }
  }

  if (!nestedChanged && updates === null) {
    return entry
  }
  return {
    ...Object.fromEntries(component),
    ...(nestedChanged ? { components: nextNested } : {}),
    ...updates,
  }
}

/**
 * Normalizes a parsed CycloneDX SBOM for OSV-Scanner without mutating the input. Safe to run on
 * already-normalized SBOMs (idempotent) and non-CycloneDX values.
 */
function normalizeSbomForOsv(document: unknown): unknown {
  if (!isJsonObject(document)) {
    return document
  }
  const parsed = fields(document)
  const components = parsed.get('components')
  if (!Array.isArray(components)) {
    return document
  }
  const normalized = normalizeComponentsList(components)
  return normalized === components
    ? document
    : { ...Object.fromEntries(parsed), components: normalized }
}

export { normalizeSbomForOsv }
