import type { FeedRepository, FeedImage } from '../../shared/findings-model.ts'
import { importStorageKey } from '../../shared/import-keys.ts'
import { array, fields, parse, string } from '../../shared/json.ts'
import type { BuildResult, Inventory } from '../pilot/messages.ts'
import { inventory } from './scan.ts'
import type { LocatedPackage } from './scan.ts'

const TARGET = /^[a-z0-9][a-z0-9._/-]{0,199}$/u

function blank(repository: string): FeedRepository {
  return {
    repository,
    artifactId: null,
    contract: null,
    ignores: [],
    imageError: null,
    imageState: 'none',
    images: [],
    importKind: null,
    lockfiles: {
      checkedAt: null,
      collected: false,
      complete: false,
      lockfiles: [],
      problem: null,
      treeProblem: null,
    },
    matchedAt: null,
    matchError: null,
    position: null,
    scannedAt: null,
    unresolved: 0,
  }
}

interface ScanInput {
  repository: FeedRepository
  document: unknown
  packages: readonly LocatedPackage[]
}

function localTarget(body: unknown, declarations?: Inventory): ScanInput {
  const input = fields(body)
  const name = string(input.get('target')).trim()
  if (!TARGET.test(name) || name.includes('..') || name.includes('//') || name.endsWith('/')) {
    throw new Error(
      'Use a lowercase target name with letters, digits, dots, underscores, slashes or hyphens.',
    )
  }
  const items = array(input.get('items'))
  const images: FeedImage[] = []
  const packages = new Map<string, LocatedPackage>()
  const entries = items.flatMap((item) => {
    const data = fields(item)
    const document = data.get('document')
    const sbom = fields(document)
    if (sbom.get('schema') === 'bomscan.sboms/v1') {
      return array(sbom.get('images'))
    }
    const service = string(data.get('service') ?? name)
    return [
      {
        service,
        reference: service,
        source: data.get('source') === 'archive' ? 'bomscan Wasm' : 'file',
        sbom: document,
      },
    ]
  })
  for (const entry of entries) {
    const image = fields(entry)
    const service = string(image.get('service'))
    if (images.some((existing) => existing.service === service)) {
      throw new Error(`Duplicate service “${service}”. Choose unique filenames.`)
    }
    const places = declarations?.artifact.name === service ? declarations.declarations : undefined
    const info = inventory(image.get('sbom'), places ?? service)
    for (const pkg of info.packages) {
      const key = JSON.stringify([pkg.ecosystem, pkg.name, pkg.version])
      const previous = packages.get(key)
      packages.set(
        key,
        previous
          ? { ...pkg, locations: [...(previous.locations ?? []), ...(pkg.locations ?? [])] }
          : pkg,
      )
    }
    if (places) {
      // The lockfile has its own search hits, but it isn't an image or a runtime service.
      continue
    }
    images.push({
      service,
      source: string(image.get('source') ?? 'file'),
      reference: string(image.get('reference') ?? service),
      components: info.components,
      unmatched: info.skipped,
      computed: false,
    })
  }
  const document =
    items.length === 1
      ? fields(items[0]).get('document')
      : { schema: 'bomscan.sboms/v1', images: entries }
  return {
    repository: {
      ...blank(importStorageKey(name)),
      contract: 'imported',
      imageState: images.length > 0 ? 'read' : 'none',
      images,
      importKind: 'local',
      scannedAt: Date.now(),
      unresolved: images.reduce((sum, image) => sum + image.unmatched, 0),
    },
    document,
    packages: [...packages.values()],
  }
}

/** Local imports and browser builds share the same package and location index. */
async function buildTarget(
  target: string,
  { outputs, sha, warnings = [] }: BuildResult,
): Promise<ScanInput> {
  const declared = outputs.find((output) => output.declarations)
  const missing = outputs
    .filter((output) => !output.sbom)
    .map(({ artifact, scope }) => `${artifact.name}: ${scope}`)
  // The download panel is temporary. Keep gaps visible after reopening a saved scan.
  const partial = declared?.partial === true || (declared?.skipped ?? 0) > 0
  if (declared && outputs.length === 1 && partial) {
    missing.push(declared.scope)
  }
  missing.push(...warnings)
  const images = await Promise.all(
    outputs
      .filter((output): output is Inventory & { sbom: File } => output.sbom !== undefined)
      .map(async ({ artifact, sbom, scope }, index) => ({
        service: artifact.name,
        reference: [
          sha,
          scope,
          index === 0 && artifact !== declared?.artifact ? declared?.scope : undefined,
        ]
          .filter(Boolean)
          .join(' · '),
        source: 'Direct browser build',
        sbom: parse(await sbom.text()),
      })),
  )
  if (images.length === 0) {
    throw new Error('No SBOM was generated. Vulnerability status is unknown.')
  }
  const document = { schema: 'bomscan.sboms/v1', images }
  const input = localTarget({ target, items: [{ document }] }, declared)
  const { repository } = input
  input.repository = {
    ...repository,
    imageError: missing.length > 0 ? missing.join(' ') : null,
    lockfiles: declared
      ? {
          ...repository.lockfiles,
          checkedAt: repository.scannedAt,
          collected: true,
          complete: !partial,
          lockfiles: [{ path: declared.artifact.name, state: 'read', problem: null, kept: false }],
        }
      : repository.lockfiles,
  }
  return input
}

export { blank, buildTarget, localTarget }
export type { ScanInput }
