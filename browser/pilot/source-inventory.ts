import type { FindingLocation } from '../../shared/osv-findings.ts'
import { extractLockfile } from '../loader/repository.ts'
import type { Inventory } from './messages.ts'

/** Reuse the direct scanner on the same checkout. Keep declared dependencies
 * separate from the components Bomscan actually found in the compiled files. */
export function sourceInventory(
  files: ReadonlyMap<string, Uint8Array>,
  name: string,
  sha: string,
): Inventory | null {
  const path = ['package-lock.json', 'pnpm-lock.yaml', 'bun.lock'].find((key) => files.has(key))
  const bytes = path === undefined ? undefined : files.get(path)
  if (path === undefined || !bytes) {
    return null
  }
  const decoder = new TextDecoder()
  const manifests = new Map<string, string>()
  for (const [file, contents] of files) {
    if (file === 'package.json' || file.endsWith('/package.json')) {
      manifests.set(
        file === 'package.json' ? '.' : file.slice(0, -'/package.json'.length),
        decoder.decode(contents),
      )
    }
  }
  const components = new Map<string, unknown>()
  const declarations = new Map<string, FindingLocation[]>()
  const skipped = extractLockfile(
    path,
    decoder.decode(bytes),
    manifests,
    (component, scope, peer) => {
      const places = declarations.get(component.purl) ?? []
      places.push({ kind: 'lockfile', path, scope, ...(peer === true ? { peer: true } : {}) })
      declarations.set(component.purl, places)
      components.set(component.purl, {
        ...component,
        ...(scope ? { properties: [{ name: 'bomscan:scope', value: scope }] } : {}),
      })
    },
  )
  const doc = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: { type: 'application', name, version: sha },
      properties: [{ name: 'bomscan:lockfile', value: path }],
    },
    components: [...components.values()],
  }
  const warning = skipped ? ` Skipped ${String(skipped)} entries without supported versions.` : ''
  return {
    artifact: new File([bytes.slice()], path),
    sbom: new File([JSON.stringify(doc)], `${name}.lock.cdx.json`, { type: 'application/json' }),
    components: components.size,
    declarations,
    skipped,
    scope: `Declared dependencies in ${path}, including development packages. Some may be absent from the build.${warning}`,
  }
}
