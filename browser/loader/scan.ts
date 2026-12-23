import type { FindingLocation } from '../../packages/matching/src/osv-findings.ts'
import { normalizeSbomForOsv } from '../../packages/matching/src/osv-sbom.ts'
import { identityOfPurl } from '../../packages/matching/src/package-identity.ts'
import type { PackageIdentity } from '../../packages/matching/src/package-identity.ts'
import { array, fields, string } from '../../shared/json.ts'

const OSV = 'https://api.osv.dev/v1/querybatch'
const BATCH = 300
const DISTRO = /^(?<name>debian|ubuntu|alpine)-v?(?<release>\d+(?:\.\d+)?)/u
const RANGE = /[\s*<>=|^]|^~/u
const order = new Intl.Collator('en')
const SUPPORTED = new Set([
  'npm',
  'Go',
  'PyPI',
  'Maven',
  'NuGet',
  'RubyGems',
  'crates.io',
  'Packagist',
  'Hex',
  'Pub',
  'SwiftURL',
  'Hackage',
  'ConanCenter',
  'CRAN',
])

interface LocatedPackage extends PackageIdentity {
  readonly locations?: readonly FindingLocation[]
  readonly purl?: string | null
}

interface Inventory {
  packages: LocatedPackage[]
  skipped: number
  components: number
}

interface Match extends LocatedPackage {
  advisories: string[]
}

// Send only package coordinates to OSV. In particular, never forward arbitrary
// purl qualifiers (download URLs, repository names or credentials) from files.
function coordinates(
  purl: string,
  component: ReadonlyMap<string, unknown>,
): PackageIdentity | null {
  const id = identityOfPurl(purl)
  if (id === null || id.name === '' || id.version === '' || RANGE.test(id.version)) {
    return null
  }
  if (SUPPORTED.has(id.ecosystem)) {
    return id
  }
  if (id.ecosystem !== 'Debian' && id.ecosystem !== 'Alpine' && id.ecosystem !== 'Ubuntu') {
    return null
  }
  const distro = new URL(purl).searchParams.get('distro')
  const parts = DISTRO.exec(distro ?? '')?.groups
  const release = parts?.['release']
  if (release === undefined || parts?.['name'] !== id.ecosystem.toLowerCase()) {
    return null
  }
  if (id.ecosystem === 'Debian') {
    // normalizeSbomForOsv restores the Debian source package from the upstream qualifier.
    return {
      ecosystem: `Debian:${Math.trunc(Number(release))}`,
      name: string(component.get('name') ?? id.name),
      version: string(component.get('version') ?? id.version),
    }
  }
  if (id.ecosystem === 'Alpine') {
    return { ...id, ecosystem: `Alpine:v${release}` }
  }
  return { ...id, ecosystem: `Ubuntu:${release}` }
}

function inventory(
  document: unknown,
  source?: string | ReadonlyMap<string, readonly FindingLocation[]>,
): Inventory {
  const packages = new Map<string, LocatedPackage>()
  let skipped = 0
  let count = 0

  function add(purl: unknown, component: ReadonlyMap<string, unknown>): void {
    const id = typeof purl === 'string' ? coordinates(purl, component) : null
    if (id === null) {
      skipped += 1
      return
    }
    const key = JSON.stringify([id.ecosystem, id.name, id.version])
    if (source === undefined || typeof purl !== 'string') {
      packages.set(key, id)
      return
    }
    const locations =
      typeof source === 'string'
        ? [{ kind: 'image' as const, path: source, scope: null }]
        : (source.get(purl) ?? [])
    packages.set(key, {
      ...id,
      purl,
      locations: [...new Set([...(packages.get(key)?.locations ?? []), ...locations])],
    })
  }

  function components(items: unknown): void {
    for (const item of array(items)) {
      count += 1
      const component = fields(item)
      // The OS itself describes the image. Installed packages carry their own distro.
      if (component.get('type') !== 'operating-system' || component.has('purl')) {
        add(component.get('purl'), component)
      }
      if (component.has('components')) {
        components(component.get('components'))
      }
    }
  }

  function read(value: unknown): void {
    const data = fields(value)
    if (data.get('bomFormat') === 'CycloneDX') {
      components(fields(normalizeSbomForOsv(value)).get('components'))
    } else if (string(data.get('spdxVersion') ?? '').startsWith('SPDX-2.')) {
      const entries = array(data.get('packages')).map((item) => {
        const pkg = fields(item)
        const ref = array(pkg.get('externalRefs') ?? [])
          .map((entry) => fields(entry))
          .find((row) => row.get('referenceType') === 'purl')
        return { purl: ref?.get('referenceLocator') }
      })
      components(fields(normalizeSbomForOsv({ components: entries })).get('components'))
    } else {
      throw new Error(
        'Choose a CycloneDX, SPDX 2 or Bomscan JSON file, or an uncompressed Docker or OCI .tar archive.',
      )
    }
  }

  const data = fields(document)
  if (data.get('schema') === 'bomscan.sboms/v1') {
    for (const entry of array(data.get('images'))) {
      read(fields(entry).get('sbom'))
    }
  } else {
    read(data.get('sbom') ?? document)
  }
  return { packages: [...packages.values()], skipped, components: count }
}

type ScanRequest = (url: string, init: RequestInit) => Promise<Response>

async function matchPackages(
  packages: readonly LocatedPackage[],
  signal: AbortSignal,
  progress: (checked: number) => void,
  request: ScanRequest = fetch,
): Promise<Match[]> {
  const matches: Match[] = []
  async function check(batch: { pkg: Match; token: string }[]): Promise<void> {
    const queries = batch.map(({ pkg, token }) => ({
      package: { ecosystem: pkg.ecosystem, name: pkg.name },
      version: pkg.version,
      ...(token === '' ? {} : { page_token: token }),
    }))
    const response = await request(OSV, {
      method: 'POST',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries }),
      signal,
    })
    if (!response.ok) {
      throw new Error(`OSV returned HTTP ${response.status}. Try the scan again.`)
    }
    const results = array(fields(await response.json()).get('results'))
    if (results.length !== batch.length) {
      throw new Error('OSV returned an incomplete response. Try the scan again.')
    }
    const next = []
    for (const [index, { pkg, token }] of batch.entries()) {
      const result = fields(results[index])
      for (const entry of array(result.get('vulns') ?? [])) {
        pkg.advisories.push(string(fields(entry).get('id')))
      }
      const more = string(result.get('next_page_token') ?? '')
      if (more === '') {
        matches.push(pkg)
      } else if (more === token) {
        throw new Error('OSV returned a repeated page. Try the scan again.')
      } else {
        next.push({ pkg, token: more })
      }
    }
    progress(matches.length)
    if (next.length > 0) {
      await check(next)
    }
  }

  for (let start = 0; start < packages.length; start += BATCH) {
    const batch = packages.slice(start, start + BATCH).map((id) => ({
      pkg: { ...id, advisories: [] },
      token: '',
    }))
    // oxlint-disable-next-line no-await-in-loop -- Keep one OSV request in flight on phones.
    await check(batch)
  }
  return matches.toSorted(
    (a, b) => b.advisories.length - a.advisories.length || order.compare(a.name, b.name),
  )
}

export { inventory, matchPackages }
export type { LocatedPackage, Match, ScanRequest }
