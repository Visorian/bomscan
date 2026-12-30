import type { PackageIdentity } from '../../packages/matching/src/index.ts'
import { array, fields, string } from '../../shared/json.ts'

export function embeddedComponents(sbom: unknown): string[] {
  return array(fields(sbom).get('components'))
    .map((item) => {
      const component = fields(item)
      return `${string(component.get('name'))}@${string(component.get('version'))}`
    })
    .toSorted()
}

const order = new Intl.Collator('en')
const separators = /[-_.]+/gu
const leadingV = /^v(?=\d)/u
function parts({ ecosystem, name, version }: PackageIdentity) {
  const key = ecosystem === 'PyPI' ? name.toLowerCase().replaceAll(separators, '-') : name
  const release = ecosystem === 'Go' ? version.replace(leadingV, '') : version
  return [ecosystem, key, release]
}
export function coordinates(pkg: PackageIdentity): string {
  return JSON.stringify(parts(pkg))
}

export interface Result {
  embedded?: string[]
  partial?: boolean
  scope: string[]
  packages: string[]
  findings: string[]
  unversioned: string[]
  unversionedSources: string[]
  probes: string[]
}

function unversionedSources(sboms: readonly unknown[], names: ReadonlySet<string>) {
  // Paths explain the result but do not participate in identity comparisons.
  const sources = new Set<string>()
  if (names.size === 0) {
    return []
  }

  for (const sbom of sboms) {
    for (const entry of array(fields(sbom).get('components'))) {
      const component = fields(entry)
      const name = string(component.get('name'))
      if (!names.has(name) || !['', 'UNKNOWN'].includes(string(component.get('version') ?? ''))) {
        continue
      }
      for (const property of array(component.get('properties') ?? [])) {
        const pair = fields(property)
        const key = string(pair.get('name'))
        if (key.startsWith('syft:location:') && key.endsWith(':path')) {
          sources.add(JSON.stringify([name, string(pair.get('value'))]))
        }
      }
    }
  }
  return [...sources].toSorted(order.compare)
}

export function report(
  scope: string[],
  packages: readonly PackageIdentity[],
  findings: readonly (PackageIdentity & { ids: readonly string[] })[],
  sboms: readonly unknown[],
): Result {
  const probes = new Set<string>()
  const keys = new Set<string>()
  const unversioned = new Set<string>()
  const names = new Set<string>()
  for (const item of findings) {
    for (const id of item.ids) {
      if (id.startsWith('TEST-')) {
        probes.add(coordinates(item))
      } else if (item.version === 'UNKNOWN' || item.version === '') {
        names.add(item.name)
        unversioned.add(JSON.stringify([item.ecosystem, item.name, id]))
      } else {
        keys.add(JSON.stringify([...parts(item), id]))
      }
    }
  }
  return {
    scope,
    unversioned: [...unversioned].toSorted(order.compare),
    unversionedSources: unversionedSources(sboms, names),
    packages: [...new Set(packages.map((pkg) => coordinates(pkg)))].toSorted(order.compare),
    findings: [...keys].toSorted(order.compare),
    probes: [...probes].toSorted(order.compare),
  }
}

export interface Project {
  language: string
  repository: string
  commit: string
  entry: string
  workspace?: string
  store?: string
  buildTools?: boolean
  automatic?: boolean
  runner?: boolean
  surface: string
}
