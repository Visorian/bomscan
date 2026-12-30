import type { FindingLocation } from '../../packages/matching/src/osv-findings.ts'
import type { DependencyInput } from './dependency-input.ts'
import type { Inventory } from './messages.ts'

export interface PackageSet {
  packages: { name: string; version: string }[]
  skipped: number
  coverage: string
}

export function checkPackageCount(count: number): void {
  if (count > 10000) {
    throw new Error('Dependency inventory exceeds 10,000 packages. Choose a smaller project.')
  }
}

/** A lockfile describes a dependency set. It cannot prove what a built image ships. */
export function dependencyInventory(
  input: DependencyInput,
  bytes: Uint8Array,
  name: string,
  sha: string,
  { packages, skipped, coverage }: PackageSet,
): Inventory {
  const ecosystem = input === 'Cargo.lock' ? 'cargo' : 'pypi'
  const declarations = new Map<string, FindingLocation[]>()
  const components = []
  for (const pkg of packages) {
    const purl = `pkg:${ecosystem}/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}`
    if (!declarations.has(purl)) {
      checkPackageCount(declarations.size + 1)
      declarations.set(purl, [{ kind: 'lockfile', path: input, scope: null }])
      components.push({ type: 'library', ...pkg, purl })
    }
  }
  if (components.length === 0) {
    throw new Error(`No supported pinned packages in ${input}. ${coverage}`)
  }
  const warning = skipped
    ? ` Skipped ${String(skipped)} unsupported ${skipped === 1 ? 'entry' : 'entries'}.`
    : ''
  const scope = `${coverage}${warning} This inventory excludes the base image and does not verify installed files.`
  const inventory = lockInventory(input, bytes, name, sha, {
    components,
    declarations,
    skipped,
    scope,
  })
  if (input === 'Cargo.lock') {
    inventory.partial = true
  }
  return inventory
}

export function lockInventory(
  path: string,
  bytes: Uint8Array,
  name: string,
  sha: string,
  {
    components,
    declarations,
    skipped,
    scope,
  }: {
    components: unknown[]
    declarations: Map<string, FindingLocation[]>
    skipped: number
    scope: string
  },
): Inventory {
  const document = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: { type: 'application', name, version: sha },
      properties: [
        { name: 'bomscan:lockfile', value: path },
        { name: 'bomscan:coverage', value: scope },
      ],
    },
    components,
  }
  return {
    artifact: new File([bytes.slice()], path),
    sbom: new File([JSON.stringify(document)], `${name}.lock.cdx.json`, {
      type: 'application/json',
    }),
    components: components.length,
    kind: 'lockfile',
    declarations,
    skipped,
    scope,
  }
}
