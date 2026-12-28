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
  probes: string[]
}

export function report(
  scope: string[],
  packages: readonly PackageIdentity[],
  findings: readonly (PackageIdentity & { ids: readonly string[] })[],
): Result {
  const probes = new Set<string>()
  const keys = new Set<string>()
  for (const item of findings) {
    for (const id of item.ids) {
      if (id.startsWith('TEST-')) {
        probes.add(coordinates(item))
      } else {
        keys.add(JSON.stringify([...parts(item), id]))
      }
    }
  }
  return {
    scope,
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
  surface: string
}
