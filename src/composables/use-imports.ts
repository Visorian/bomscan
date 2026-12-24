import { ref, shallowRef } from 'vue'
import type { Ref, ShallowRef } from 'vue'

import type {
  ImportedImageSummary,
  ImportedTargetSummary,
  ImportKind,
} from '../../server/import-targets.ts'
import { importTargetName } from '../../shared/import-keys.ts'
import { array, fields, number, optional, string } from '../../shared/json.ts'
import { apiRequest } from './api-request.ts'
import { archiveSupported, pages } from './engine.ts'

const INVALID_RESPONSE = 'The server returned an invalid imported targets response.'
const FILE_EXTENSION = /(?:(?:\.cdx|\.sbom|\.spdx)?\.json|\.tar)$/iu
const JSON_LIMIT = 32 * 1024 * 1024

function parseKind(value: unknown): ImportKind {
  if (value === 'local' || value === 'oci' || value === 'mixed') {
    return value
  }
  throw new TypeError(INVALID_RESPONSE)
}

async function downloadSbom(repository: string, fileName: string): Promise<void> {
  const documentData = await apiRequest(
    `/api/direct/download?repository=${encodeURIComponent(repository)}`,
  )
  const link = document.createElement('a')
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify(documentData)], { type: 'application/json' }),
  )
  link.download = fileName.replaceAll('/', '-')
  link.click()
  setTimeout(() => {
    URL.revokeObjectURL(link.href)
  }, 1000)
}

function parseImageSummary(value: unknown): ImportedImageSummary {
  const data = fields(value)
  return {
    components: number(data.get('components')),
    digest: optional(data.get('digest'), string),
    packages: number(data.get('packages')),
    reference: string(data.get('reference')),
    service: string(data.get('service')),
    source: string(data.get('source')),
  }
}

/** Validates a `GET /api/imports` JSON payload from the server. */
function parseImportedTargetsResponse(value: unknown): readonly ImportedTargetSummary[] {
  const root = fields(value)
  return array(root.get('targets')).map((entry): ImportedTargetSummary => {
    const data = fields(entry)
    return {
      components: number(data.get('components')),
      findings: number(data.get('findings')),
      images: array(data.get('images')).map((image) => parseImageSummary(image)),
      importedAt: number(data.get('importedAt')),
      kind: parseKind(data.get('kind')),
      matchError: optional(data.get('matchError'), string),
      matchedAt: optional(data.get('matchedAt'), number),
      metadata: data.get('metadata') ?? null,
      name: string(data.get('name')),
      packages: number(data.get('packages')),
      storageKey: string(data.get('storageKey')),
    }
  })
}

interface ImportFormSubmission {
  readonly target: string
  readonly files: readonly string[]
  readonly uploads: readonly File[]
  readonly images: readonly string[]
  readonly sbomReferences: readonly string[]
  readonly publicKeys: readonly string[]
  readonly sbomRepo?: string
  readonly platform?: string
  readonly scanMissing: boolean
}

interface ImportsState {
  readonly targets: ShallowRef<readonly ImportedTargetSummary[] | null>
  readonly loading: Ref<boolean>
  readonly busy: Ref<boolean>
  readonly progress: Ref<string>
  readonly cancel: () => void
  readonly error: Ref<string>
  readonly feedback: Ref<string>
  readonly load: () => Promise<void>
  readonly submitImport: (submission: ImportFormSubmission) => Promise<boolean>
  readonly removeTarget: (name: string) => Promise<boolean>
}

function message(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback
}

interface Upload {
  readonly document: unknown
  readonly service?: string
  readonly source?: 'archive'
  /** What the cataloger says of an archive's image besides its SBOM. */
  readonly record?: unknown
}

/** Inline documents have no server path to derive a service name from. */
async function readUpload(
  file: File,
  signal: AbortSignal,
  progress: (message: string) => void,
): Promise<Upload> {
  const service = file.name.replace(FILE_EXTENSION, '')
  if (pages && file.name.toLowerCase().endsWith('.tar')) {
    if (!archiveSupported) {
      throw new Error('This browser cannot scan image archives. Choose an SBOM file instead.')
    }
    progress(`Opening ${file.name} in WebAssembly…`)
    const { readArchive } = await import('../../browser/loader/read-archive.ts')
    const { document, record } = await readArchive(file, signal, progress)
    return { document, service, source: 'archive', record }
  }
  if (pages && file.size > JSON_LIMIT) {
    throw new Error(`Choose an SBOM up to 32 MiB. “${file.name}” exceeds this limit.`)
  }
  progress(`Reading ${file.name}…`)
  const text = await file.text()
  let document: unknown
  try {
    document = JSON.parse(text)
  } catch {
    throw new Error(`“${file.name}” is not valid JSON.`)
  }
  let data = fields(document)
  if (pages && data.has('sbom')) {
    document = data.get('sbom')
    data = fields(document)
  }
  if (data.get('schema') === 'bomscan.sboms/v1') {
    return { document }
  }
  if (
    data.get('bomFormat') === 'CycloneDX' ||
    (pages && string(data.get('spdxVersion') ?? '').startsWith('SPDX-2.'))
  ) {
    return { document, service }
  }
  const formats = pages ? 'CycloneDX, SPDX 2 or Bomscan' : 'CycloneDX or Bomscan'
  throw new Error(`Choose a ${formats} SBOM. “${file.name}” has an unsupported format.`)
}

/** Lists, ingests, and deletes generic imported targets via `/api/imports`. */
function useImports(onChanged?: () => void): ImportsState {
  const targets = shallowRef<readonly ImportedTargetSummary[] | null>(null)
  const loading = ref(false)
  const busy = ref(false)
  const error = ref('')
  const feedback = ref('')
  const progress = ref('')
  let active: AbortController | null = null

  function cancel(): void {
    active?.abort()
  }

  async function load(): Promise<void> {
    loading.value = true
    error.value = ''
    try {
      targets.value = parseImportedTargetsResponse(await apiRequest('/api/imports'))
    } catch (error_) {
      error.value = message(error_, 'Could not load imported targets.')
    } finally {
      loading.value = false
    }
  }

  async function submitImport(submission: ImportFormSubmission): Promise<boolean> {
    if (busy.value) {
      return false
    }
    busy.value = true
    error.value = ''
    feedback.value = ''
    const controller = new AbortController()
    active = controller
    try {
      const items: Upload[] = []
      for (const file of submission.uploads) {
        // oxlint-disable-next-line no-await-in-loop -- Limit the phone to one Wasm cataloger at a time.
        const item = await readUpload(file, controller.signal, (line) => {
          progress.value = line
        })
        controller.signal.throwIfAborted()
        items.push(item)
      }
      progress.value = pages ? 'Checking packages with OSV…' : ''
      await apiRequest('/api/imports', {
        ...(pages ? { signal: controller.signal } : {}),
        body: {
          ...(items.length > 0 ? { items } : {}),
          ...(submission.files.length > 0 ? { files: submission.files } : {}),
          ...(submission.images.length > 0 ? { images: submission.images } : {}),
          ...(submission.platform === undefined || submission.platform === ''
            ? {}
            : { platform: submission.platform }),
          ...(submission.publicKeys.length > 0 ? { publicKeys: submission.publicKeys } : {}),
          ...(submission.sbomReferences.length > 0
            ? { sbomReferences: submission.sbomReferences }
            : {}),
          ...(submission.sbomRepo === undefined || submission.sbomRepo === ''
            ? {}
            : { sbomRepo: submission.sbomRepo }),
          scanMissing: submission.scanMissing,
          target: submission.target,
        },
        method: 'POST',
      })
      active = null
      progress.value = ''
      targets.value = parseImportedTargetsResponse(await apiRequest('/api/imports'))
      feedback.value = `Imported "${submission.target}".`
      onChanged?.()
      return true
    } catch (error_) {
      if (controller.signal.aborted) {
        feedback.value = 'Import cancelled.'
      } else {
        error.value = message(error_, 'Could not import the target.')
      }
      return false
    } finally {
      active = null
      progress.value = ''
      busy.value = false
    }
  }

  async function removeTarget(name: string): Promise<boolean> {
    busy.value = true
    error.value = ''
    feedback.value = ''
    try {
      await apiRequest('/api/imports', { body: { name }, method: 'DELETE' })
      targets.value = parseImportedTargetsResponse(await apiRequest('/api/imports'))
      feedback.value = `Removed "${importTargetName(name)}".`
      onChanged?.()
      return true
    } catch (error_) {
      error.value = message(error_, 'Could not remove the target.')
      return false
    } finally {
      busy.value = false
    }
  }

  return {
    busy,
    cancel,
    error,
    feedback,
    load,
    loading,
    progress,
    removeTarget,
    submitImport,
    targets,
  }
}

export { downloadSbom, FILE_EXTENSION, parseImportedTargetsResponse, useImports }
export type { ImportsState }
