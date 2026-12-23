/*
 * Generic external SBOM ingestion: imports local CycloneDX documents, bomscan.sboms/v1 bundles,
 * inline JSON payloads, and remote OCI image or SBOM artifact references (via `bomscan-engine
 * sbom`) into validated named targets isolated from GitHub repository storage.
 */
import { randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, open, rm, writeFile } from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'

import type { Database } from '@tursodatabase/database'
import { normalizeSbomForOsv } from '@visorian/bomscan-matching'

import { importStorageKey } from '../shared/import-keys.ts'
import { array, fields, number, parse, string } from '../shared/json.ts'
import type { InventorySource } from '../shared/sbom-source.ts'
import type { ComputedEngine } from './computed-engine.ts'
import { collectOciSboms } from './engine.ts'
import type { OciSbomItem, OciSbomReceipt, OciSbomRequest, OciSbomResult } from './engine.ts'
import { matchRepository } from './findings.ts'
import type { MatchState } from './findings.ts'
import { components as extractComponents, IMPORTED, parseSboms } from './image-artifacts.ts'
import type { Component, InventoryImage } from './image-artifacts.ts'
import { componentRows } from './image-inventory.ts'
import type { OsvScanner } from './osv-scanner.ts'
import { SettingsError } from './settings-error.ts'

const MAX_IMPORT_FILE_BYTES = 67_108_864
const MAX_IMPORT_BODY_BYTES = 67_108_864
const MAX_PUBLIC_KEY_BYTES = 1_048_576
const MAX_TARGET_NAME_LENGTH = 200
const HTTP_BAD_REQUEST = 400
const HTTP_NOT_FOUND = 404
const HTTP_TOO_LARGE = 413
const PRIVATE_DIR_MODE = 0o700
const PRIVATE_FILE_MODE = 0o600
const DEFAULT_OCI_TIMEOUT = 600_000
const TARGET_NAME = /^[a-z0-9][a-z0-9._/-]*$/u
const SERVICE_SANITIZER = /[^a-z0-9._-]+/gu
const LEADING_TRAILING_PUNCT = /^[._-]+|[._-]+$/gu
const SBOM_EXTENSION = /(?:\.cdx|\.sbom)?\.json$/u
/** The tables an imported target's inventory and findings occupy; replacing or deleting it clears them. */
const IMPORT_TABLES = [
  'image_components',
  'image_sboms',
  'image_inventories',
  'image_reads',
  'findings',
  'finding_locations',
  'matches',
]

type ImportKind = 'local' | 'oci' | 'mixed'

interface ImportItem {
  readonly service?: string
  readonly file?: string
  readonly document?: unknown
  readonly reference?: string
  readonly sbomReference?: string
}

interface ImportRequest {
  readonly target: string
  readonly items?: readonly ImportItem[]
  readonly files?: readonly string[]
  readonly images?: readonly string[]
  readonly references?: readonly string[]
  readonly sbomReferences?: readonly string[]
  readonly sbomRefs?: readonly string[]
  readonly document?: unknown
  readonly service?: string
  readonly platform?: string
  readonly publicKeys?: readonly string[]
  readonly sbomRepo?: string
  readonly scanMissing?: boolean
  readonly match?: boolean
}

interface ImportedImageSummary {
  readonly service: string
  readonly reference: string
  readonly digest: string | null
  readonly source: string
  readonly components: number
  readonly packages: number
}

interface ImportedTargetSummary {
  readonly name: string
  readonly storageKey: string
  readonly kind: ImportKind
  readonly importedAt: number
  readonly images: readonly ImportedImageSummary[]
  readonly components: number
  readonly packages: number
  readonly findings: number
  readonly matchedAt: number | null
  readonly matchError: string | null
  readonly metadata: unknown
}

interface ImportResult {
  readonly target: ImportedTargetSummary
  readonly match: MatchState | null
  readonly ociReceipt: OciSbomReceipt | null
}

type OciSbomRunner = (
  request: OciSbomRequest,
  engine: Pick<ComputedEngine, 'cache' | 'executable' | 'syft' | 'timeout' | 'signal'>,
) => Promise<OciSbomResult>

interface ImportDependencies {
  readonly database: Database
  readonly engine: Pick<ComputedEngine, 'cache' | 'executable' | 'syft' | 'timeout' | 'signal'>
  readonly scanner?: () => Promise<OsvScanner>
  readonly ociSbom?: OciSbomRunner
}

/** Validates an external import target name (`^[a-z0-9][a-z0-9._/-]*$`, no path traversal). */
function validateTargetName(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_TARGET_NAME_LENGTH) {
    throw new SettingsError(
      'Target name must be a non-empty string up to 200 characters.',
      HTTP_BAD_REQUEST,
    )
  }
  if (
    !TARGET_NAME.test(value) ||
    value.includes('..') ||
    value.includes('//') ||
    value.endsWith('/')
  ) {
    throw new SettingsError(
      `Invalid target name "${value}": use lowercase letters, digits, '.', '_', '-', or '/' without '..' or trailing '/'.`,
      HTTP_BAD_REQUEST,
    )
  }
  return value
}

function isObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function optionalNonEmptyString(
  map: ReadonlyMap<string, unknown>,
  key: string,
): string | undefined {
  const value = map.get(key)
  if (value === undefined || value === null) {
    return undefined
  }
  if (typeof value !== 'string') {
    throw new SettingsError(`"${key}" must be a string.`, HTTP_BAD_REQUEST)
  }
  const trimmed = value.trim()
  return trimmed === '' ? undefined : trimmed
}

function optionalStringList(
  map: ReadonlyMap<string, unknown>,
  key: string,
): readonly string[] | undefined {
  const value = map.get(key)
  if (value === undefined || value === null) {
    return undefined
  }
  if (!Array.isArray(value)) {
    throw new SettingsError(`"${key}" must be an array of strings.`, HTTP_BAD_REQUEST)
  }
  const result: string[] = []
  for (const entry of value) {
    if (typeof entry !== 'string' || entry.trim() === '') {
      throw new SettingsError(
        `Every entry of "${key}" must be a non-empty string.`,
        HTTP_BAD_REQUEST,
      )
    }
    result.push(entry)
  }
  return result
}

function optionalBoolean(map: ReadonlyMap<string, unknown>, key: string): boolean | undefined {
  const value = map.get(key)
  if (value === undefined || value === null) {
    return undefined
  }
  if (typeof value !== 'boolean') {
    throw new SettingsError(`"${key}" must be a boolean.`, HTTP_BAD_REQUEST)
  }
  return value
}

function splitServicePrefix(raw: string): { readonly service?: string; readonly value: string } {
  const eq = raw.indexOf('=')
  if (eq > 0) {
    const candidate = raw.slice(0, eq)
    if (!candidate.includes('/') && !candidate.includes(':') && !candidate.includes('@')) {
      return { service: candidate, value: raw.slice(eq + 1) }
    }
  }
  return { value: raw }
}

interface ParsedImportRequest {
  readonly target: string
  readonly items: readonly ImportItem[]
  readonly platform?: string
  readonly publicKeys: readonly string[]
  readonly sbomRepo?: string
  readonly scanMissing: boolean
  readonly match: boolean
}

function parseImportItem(raw: unknown, index: number): ImportItem {
  if (!isObject(raw)) {
    throw new SettingsError(`Import item ${index} must be an object.`, HTTP_BAD_REQUEST)
  }
  const entry = fields(raw)
  const service = optionalNonEmptyString(entry, 'service')
  const file = optionalNonEmptyString(entry, 'file')
  const reference =
    optionalNonEmptyString(entry, 'reference') ?? optionalNonEmptyString(entry, 'image')
  const sbomReference =
    optionalNonEmptyString(entry, 'sbomReference') ?? optionalNonEmptyString(entry, 'sbomRef')
  const hasDocument =
    entry.has('document') && entry.get('document') !== undefined && entry.get('document') !== null
  const document = hasDocument ? entry.get('document') : undefined
  const setCount =
    (file === undefined ? 0 : 1) +
    (document === undefined ? 0 : 1) +
    (reference === undefined ? 0 : 1) +
    (sbomReference === undefined ? 0 : 1)
  if (setCount !== 1) {
    throw new SettingsError(
      `Import item ${index} must set exactly one of "file", "document", "reference", or "sbomReference".`,
      HTTP_BAD_REQUEST,
    )
  }
  return {
    ...(document === undefined ? {} : { document }),
    ...(file === undefined ? {} : { file }),
    ...(reference === undefined ? {} : { reference }),
    ...(sbomReference === undefined ? {} : { sbomReference }),
    ...(service === undefined ? {} : { service }),
  }
}

function parseImportRequest(body: unknown): ParsedImportRequest {
  if (!isObject(body)) {
    throw new SettingsError('Import request body must be a JSON object.', HTTP_BAD_REQUEST)
  }
  const data = fields(body)
  const target = validateTargetName(data.get('target'))
  const platform = optionalNonEmptyString(data, 'platform')
  const sbomRepo = optionalNonEmptyString(data, 'sbomRepo')
  const scanMissing = optionalBoolean(data, 'scanMissing') ?? false
  const match = optionalBoolean(data, 'match') ?? true
  const publicKeys = optionalStringList(data, 'publicKeys') ?? []
  const items: ImportItem[] = []

  const rawItems = data.get('items')
  if (rawItems !== undefined && rawItems !== null) {
    if (!Array.isArray(rawItems)) {
      throw new SettingsError('"items" must be an array.', HTTP_BAD_REQUEST)
    }
    for (const [index, entry] of rawItems.entries()) {
      items.push(parseImportItem(entry, index))
    }
  }
  for (const file of optionalStringList(data, 'files') ?? []) {
    const parsed = splitServicePrefix(file)
    items.push({
      file: parsed.value,
      ...(parsed.service === undefined ? {} : { service: parsed.service }),
    })
  }
  for (const image of [
    ...(optionalStringList(data, 'images') ?? []),
    ...(optionalStringList(data, 'references') ?? []),
  ]) {
    const parsed = splitServicePrefix(image)
    items.push({
      reference: parsed.value,
      ...(parsed.service === undefined ? {} : { service: parsed.service }),
    })
  }
  for (const ref of [
    ...(optionalStringList(data, 'sbomReferences') ?? []),
    ...(optionalStringList(data, 'sbomRefs') ?? []),
  ]) {
    const parsed = splitServicePrefix(ref)
    items.push({
      sbomReference: parsed.value,
      ...(parsed.service === undefined ? {} : { service: parsed.service }),
    })
  }
  const topDocument = data.get('document')
  if (topDocument !== undefined && topDocument !== null) {
    const service = optionalNonEmptyString(data, 'service')
    items.push({
      document: topDocument,
      ...(service === undefined ? {} : { service }),
    })
  }
  if (items.length === 0) {
    throw new SettingsError(
      'Import requires at least one item (file, document, reference, or sbomReference).',
      HTTP_BAD_REQUEST,
    )
  }
  return {
    items,
    match,
    ...(platform === undefined ? {} : { platform }),
    publicKeys,
    ...(sbomRepo === undefined ? {} : { sbomRepo }),
    scanMissing,
    target,
  }
}

function deriveServiceFromPath(path: string): string {
  const file = basename(path).toLowerCase().replace(SBOM_EXTENSION, '')
  const cleaned = file.replaceAll(SERVICE_SANITIZER, '-').replaceAll(LEADING_TRAILING_PUNCT, '')
  return cleaned === '' ? 'sbom' : cleaned
}

const READ_CHUNK_BYTES = 64 * 1024

async function readHandleBounded(
  handle: FileHandle,
  maxBytes: number,
  label: string,
  path: string,
): Promise<Buffer> {
  const chunks: Buffer[] = []
  let total = 0
  const readNext = async (): Promise<void> => {
    const remaining = maxBytes - total + 1
    const chunkSize = Math.min(READ_CHUNK_BYTES, remaining)
    const buffer = Buffer.allocUnsafe(chunkSize)
    const { bytesRead } = await handle.read(buffer, 0, chunkSize, null)
    if (bytesRead === 0) {
      return
    }
    total += bytesRead
    if (total > maxBytes) {
      throw new SettingsError(
        `${label} "${path}" exceeds the ${maxBytes}-byte limit.`,
        HTTP_TOO_LARGE,
      )
    }
    chunks.push(bytesRead === chunkSize ? buffer : buffer.subarray(0, bytesRead))
    await readNext()
  }
  await readNext()
  return Buffer.concat(chunks, total)
}

/** Opens a regular file once and enforces a strict byte cap while reading UTF-8 text. */
async function readBoundedTextFile(
  path: string,
  maxBytes: number,
  label = 'Import file',
): Promise<string> {
  let handle: FileHandle
  try {
    handle = await open(path, 'r')
  } catch (error) {
    throw new SettingsError(
      `Could not read ${label.toLowerCase()} "${path}": ${error instanceof Error ? error.message : String(error)}`,
      HTTP_BAD_REQUEST,
    )
  }
  try {
    const info = await handle.stat()
    if (!info.isFile()) {
      throw new SettingsError(`${label} "${path}" is not a regular file.`, HTTP_BAD_REQUEST)
    }
    if (info.size > maxBytes) {
      throw new SettingsError(
        `${label} "${path}" exceeds the ${maxBytes}-byte limit.`,
        HTTP_TOO_LARGE,
      )
    }
    const content = await readHandleBounded(handle, maxBytes, label, path)
    return content.toString('utf8')
  } catch (error) {
    if (error instanceof SettingsError) {
      throw error
    }
    throw new SettingsError(
      `Could not read ${label.toLowerCase()} "${path}": ${error instanceof Error ? error.message : String(error)}`,
      HTTP_BAD_REQUEST,
    )
  } finally {
    await handle.close()
  }
}

async function readBoundedJsonFile(path: string): Promise<unknown> {
  const text = await readBoundedTextFile(path, MAX_IMPORT_FILE_BYTES, 'Import file')
  try {
    return parse(text)
  } catch {
    throw new SettingsError(`Import file "${path}" is not valid JSON.`, HTTP_BAD_REQUEST)
  }
}

interface ParsedDocument {
  readonly images: readonly InventoryImage[]
  readonly scannedAt: number | null
}

function validateCycloneDxComponents(value: unknown, path = 'components'): void {
  if (value === undefined) {
    return
  }
  if (!Array.isArray(value)) {
    throw new SettingsError(`CycloneDX "${path}" must be an array when present.`, HTTP_BAD_REQUEST)
  }
  for (const [index, entry] of value.entries()) {
    if (!isObject(entry)) {
      throw new SettingsError(`CycloneDX "${path}[${index}]" must be an object.`, HTTP_BAD_REQUEST)
    }
    const nested = fields(entry).get('components')
    if (nested !== undefined) {
      validateCycloneDxComponents(nested, `${path}[${index}].components`)
    }
  }
}

function normalizeCycloneDx(raw: unknown): {
  readonly document: unknown
  readonly components: readonly Component[]
} {
  if (!isObject(raw)) {
    throw new SettingsError('CycloneDX document must be a JSON object.', HTTP_BAD_REQUEST)
  }
  const normalized = normalizeSbomForOsv(raw)
  const doc = fields(normalized)
  if (
    doc.get('bomFormat') !== 'CycloneDX' ||
    typeof doc.get('specVersion') !== 'string' ||
    doc.get('specVersion') === ''
  ) {
    throw new SettingsError('Document is not a valid CycloneDX SBOM.', HTTP_BAD_REQUEST)
  }
  const rawComponents = doc.get('components')
  validateCycloneDxComponents(rawComponents)
  let parsedComponents: readonly Component[]
  try {
    parsedComponents = extractComponents(rawComponents)
  } catch (error) {
    throw new SettingsError(
      `Invalid CycloneDX component: ${error instanceof Error ? error.message : String(error)}`,
      HTTP_BAD_REQUEST,
    )
  }
  return {
    components: parsedComponents,
    document: normalized,
  }
}

function parseBomscanBundleDocument(
  raw: unknown,
  defaultSource: InventorySource,
  service?: string,
): ParsedDocument {
  const { images, scannedAt } = parseSboms(raw, {
    defaultSource,
    document: normalizeCycloneDx,
    invalid: (message) => new SettingsError(message, HTTP_BAD_REQUEST),
  })
  return {
    images:
      service !== undefined && images.length === 1
        ? images.map((image) => ({ ...image, service }))
        : images,
    scannedAt,
  }
}

function parseImportedDocument(
  raw: unknown,
  options: {
    readonly defaultSource: InventorySource
    readonly referenceFallback: string
    readonly service?: string
  },
): ParsedDocument {
  if (!isObject(raw)) {
    throw new SettingsError('Import document must be a JSON object.', HTTP_BAD_REQUEST)
  }
  const doc = fields(raw)
  if (doc.get('schema') === 'bomscan.sboms/v1') {
    return parseBomscanBundleDocument(raw, options.defaultSource, options.service)
  }
  if (doc.get('bomFormat') === 'CycloneDX') {
    const { components, document } = normalizeCycloneDx(raw)
    const service = options.service ?? deriveServiceFromPath(options.referenceFallback)
    return {
      images: [
        {
          components,
          coverage: null,
          digest: null,
          provenance: null,
          reference: options.referenceFallback,
          sbom: document,
          service,
          source: options.defaultSource,
        },
      ],
      scannedAt: null,
    }
  }
  throw new SettingsError(
    'Unsupported import document: expected CycloneDX JSON or bomscan.sboms/v1.',
    HTTP_BAD_REQUEST,
  )
}

async function writeOnePublicKey(directory: string, entry: string, index: number): Promise<string> {
  const trimmed = entry.trim()
  let pemContent: string
  if (trimmed.includes('-----BEGIN ')) {
    if (Buffer.byteLength(entry, 'utf8') > MAX_PUBLIC_KEY_BYTES) {
      throw new SettingsError('Public key PEM exceeds size limit.', HTTP_TOO_LARGE)
    }
    pemContent = entry
  } else {
    pemContent = await readBoundedTextFile(trimmed, MAX_PUBLIC_KEY_BYTES, 'Public key')
  }
  const keyPath = join(directory, `public-key-${index}.pem`)
  await writeFile(keyPath, pemContent, { mode: PRIVATE_FILE_MODE })
  return keyPath
}

async function writeTempPublicKeys(directory: string, keys: readonly string[]): Promise<string[]> {
  return await Promise.all(
    keys.map(async (entry, index) => await writeOnePublicKey(directory, entry, index)),
  )
}

async function resolveRemoteItems(
  deps: ImportDependencies,
  parsed: ParsedImportRequest,
  remoteItems: readonly ImportItem[],
): Promise<{ readonly parsedDoc: ParsedDocument; readonly receipt: OciSbomReceipt }> {
  const workDir = await mkdtemp(join(tmpdir(), 'bomscan-oci-import-'))
  try {
    await mkdir(workDir, { mode: PRIVATE_DIR_MODE, recursive: true })
    const keyPaths = await writeTempPublicKeys(workDir, parsed.publicKeys)
    const engineItems: OciSbomItem[] = remoteItems.map((item) => ({
      ...(item.service === undefined ? {} : { service: item.service }),
      ...(item.reference === undefined ? {} : { image: item.reference }),
      ...(item.sbomReference === undefined ? {} : { sbomRef: item.sbomReference }),
    }))
    const runner = deps.ociSbom ?? collectOciSboms
    const request: OciSbomRequest = {
      items: engineItems,
      manifestPath: join(workDir, 'manifest.json'),
      output: join(workDir, 'out'),
      ...(parsed.platform === undefined ? {} : { platform: parsed.platform }),
      ...(keyPaths.length === 0 ? {} : { publicKeys: keyPaths }),
      ...(parsed.sbomRepo === undefined ? {} : { sbomRepo: parsed.sbomRepo }),
      scanMissing: parsed.scanMissing,
    }
    let result: OciSbomResult
    try {
      result = await runner(request, {
        ...deps.engine,
        timeout: deps.engine.timeout || DEFAULT_OCI_TIMEOUT,
      })
    } catch (error) {
      throw new SettingsError(
        error instanceof Error ? error.message : String(error),
        HTTP_BAD_REQUEST,
      )
    }
    const parsedDoc = parseBomscanBundleDocument(result.bundle, 'oci')
    return { parsedDoc, receipt: result.receipt }
  } finally {
    await rm(workDir, { force: true, recursive: true })
  }
}

/**
 * Ingests local files, inline documents, and/or remote OCI SBOM/image references into a named
 * target. All inputs are fetched, normalized, and validated before the database is modified, so
 * any failure leaves any previous inventory for the target intact.
 */
async function importTarget(deps: ImportDependencies, rawRequest: unknown): Promise<ImportResult> {
  const parsed = parseImportRequest(rawRequest)
  const localItems = parsed.items.filter(
    (item) => item.file !== undefined || item.document !== undefined,
  )
  const remoteItems = parsed.items.filter(
    (item) => item.reference !== undefined || item.sbomReference !== undefined,
  )
  let kind: ImportKind = 'local'
  if (localItems.length > 0 && remoteItems.length > 0) {
    kind = 'mixed'
  } else if (remoteItems.length > 0) {
    kind = 'oci'
  }

  const images: InventoryImage[] = []
  let scannedAt: number | null = null

  const localDocs = await Promise.all(
    localItems.map(async (item): Promise<ParsedDocument> => {
      const { raw, referenceFallback } =
        item.file === undefined
          ? {
              raw: item.document,
              referenceFallback: `inline:${item.service ?? 'sbom'}`,
            }
          : {
              raw: await readBoundedJsonFile(item.file),
              referenceFallback: item.file,
            }
      return parseImportedDocument(raw, {
        defaultSource: 'file',
        referenceFallback,
        ...(item.service === undefined ? {} : { service: item.service }),
      })
    }),
  )
  for (const doc of localDocs) {
    images.push(...doc.images)
    if (doc.scannedAt !== null) {
      scannedAt = doc.scannedAt
    }
  }

  let ociReceipt: OciSbomReceipt | null = null
  if (remoteItems.length > 0) {
    const resolved = await resolveRemoteItems(deps, parsed, remoteItems)
    ociReceipt = resolved.receipt
    images.push(...resolved.parsedDoc.images)
    if (resolved.parsedDoc.scannedAt !== null) {
      scannedAt = resolved.parsedDoc.scannedAt
    }
  }

  if (images.length === 0) {
    throw new SettingsError('Import resolved no image inventories.', HTTP_BAD_REQUEST)
  }

  const seenServices = new Set<string>()
  for (const image of images) {
    if (seenServices.has(image.service)) {
      throw new SettingsError(
        `Duplicate service "${image.service}" in import for target "${parsed.target}".`,
        HTTP_BAD_REQUEST,
      )
    }
    seenServices.add(image.service)
  }

  const importedAt = Date.now()
  const storageKey = importStorageKey(parsed.target)
  const serializedMetadata = JSON.stringify({
    importId: randomUUID(),
    // Resolution replaces the requested tag with a digest. Keep it to identify repeat imports.
    requestedImage: parsed.items.length === 1 ? parsed.items[0]?.reference : undefined,
    ...(parsed.platform === undefined ? {} : { platform: parsed.platform }),
    ...(parsed.sbomRepo === undefined ? {} : { sbomRepo: parsed.sbomRepo }),
    scanMissing: parsed.scanMissing,
    sources: [...new Set(images.map((image) => image.source))].toSorted(),
    verified: ociReceipt?.verified ?? false,
  })
  const expectedGeneration = `${importedAt}:${serializedMetadata}`

  const imageStatements: { readonly sql: string; readonly args: unknown[] }[] = []
  for (const image of images) {
    imageStatements.push(
      {
        args: [
          storageKey,
          image.service,
          image.reference,
          image.digest,
          image.source,
          JSON.stringify(image.sbom),
          null,
          image.coverage === null ? null : JSON.stringify(image.coverage),
        ],
        sql: 'INSERT INTO image_sboms VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      },
      ...componentRows(storageKey, image.service, image.components),
    )
  }

  // Atomically replace target inventory and clear obsolete match results (including when match: false).
  await deps.database.batch(
    [
      ...IMPORT_TABLES.map((table) => ({
        args: [storageKey],
        sql: `DELETE FROM ${table} WHERE repository = ?`,
      })),
      {
        args: [parsed.target, kind, importedAt, serializedMetadata],
        sql: `INSERT INTO imported_targets (name, kind, imported_at, metadata) VALUES (?, ?, ?, ?)
          ON CONFLICT (name) DO UPDATE SET kind = excluded.kind, imported_at = excluded.imported_at,
            metadata = excluded.metadata`,
      },
      {
        args: [storageKey, 'imported', IMPORTED, null, scannedAt ?? importedAt, null],
        sql: 'INSERT INTO image_inventories VALUES (?, ?, ?, ?, ?, ?, NULL)',
      },
      ...imageStatements,
      {
        args: [storageKey, importedAt, null],
        sql: 'INSERT OR REPLACE INTO image_reads VALUES (?, ?, ?)',
      },
    ],
    'immediate',
  )

  let match: MatchState | null = null
  if (parsed.match) {
    const scanner =
      deps.scanner === undefined
        ? new Error('osv-scanner is not configured.')
        : await deps
            .scanner()
            .catch(
              (error: unknown) =>
                new Error(
                  `osv-scanner is unavailable: ${error instanceof Error ? error.message : String(error)}`,
                ),
            )
    match = await matchRepository(deps.database, scanner, storageKey, expectedGeneration)
  }

  const target = await getImportedTarget(deps.database, parsed.target)
  if (target === null) {
    throw new Error(`Imported target "${parsed.target}" disappeared after save.`)
  }
  return { match, ociReceipt, target }
}

function parseKind(value: unknown): ImportKind {
  if (value === 'local' || value === 'oci' || value === 'mixed') {
    return value
  }
  return 'local'
}

/** A bundle's embedded image sources can differ from how it was imported. */
async function importKind(database: Database, name: string): Promise<ImportKind | null> {
  const row: unknown = await database.get('SELECT kind FROM imported_targets WHERE name = ?', name)
  return row === undefined ? null : parseKind(fields(row).get('kind'))
}

async function targetImages(
  database: Database,
  storageKey: string,
): Promise<ImportedImageSummary[]> {
  const rows: unknown = await database.all(
    `SELECT s.service, s.reference, s.digest, s.source,
       count(c.ordinal) AS components,
       count(DISTINCT c.package) AS packages
     FROM image_sboms s
     LEFT JOIN image_components c ON c.repository = s.repository AND c.service = s.service
     WHERE s.repository = ?
     GROUP BY s.service, s.reference, s.digest, s.source
     ORDER BY s.service`,
    storageKey,
  )
  return array(rows).map((entry) => {
    const row = fields(entry)
    const digest = row.get('digest')
    return {
      components: number(row.get('components')),
      digest: typeof digest === 'string' ? digest : null,
      packages: number(row.get('packages')),
      reference: string(row.get('reference')),
      service: string(row.get('service')),
      source: string(row.get('source')),
    }
  })
}

async function getImportedTarget(
  database: Database,
  name: string,
): Promise<ImportedTargetSummary | null> {
  const storageKey = importStorageKey(name)
  const row: unknown = await database.get(
    `SELECT t.name, t.kind, t.imported_at, t.metadata,
       (SELECT count(*) FROM image_components c WHERE c.repository = ?) AS components,
       (SELECT count(DISTINCT c.package) FROM image_components c WHERE c.repository = ?) AS packages,
       (SELECT count(*) FROM findings f WHERE f.repository = ? AND f.origin = 'match') AS findings,
       m.matched_at, m.error AS match_error
     FROM imported_targets t
     LEFT JOIN matches m ON m.repository = ?
     WHERE t.name = ?`,
    storageKey,
    storageKey,
    storageKey,
    storageKey,
    name,
  )
  if (row === undefined) {
    return null
  }
  const data = fields(row)
  const matchedAt = data.get('matched_at')
  const matchError = data.get('match_error')
  const rawMetadata = data.get('metadata')
  return {
    components: number(data.get('components')),
    findings: number(data.get('findings')),
    images: await targetImages(database, storageKey),
    importedAt: number(data.get('imported_at')),
    kind: parseKind(data.get('kind')),
    matchError: typeof matchError === 'string' ? matchError : null,
    matchedAt: typeof matchedAt === 'number' ? matchedAt : null,
    metadata: typeof rawMetadata === 'string' ? parse(rawMetadata) : null,
    name: string(data.get('name')),
    packages: number(data.get('packages')),
    storageKey,
  }
}

/** Lists all imported targets with image, component, package, and match summaries. */
async function listImportedTargets(
  database: Database,
): Promise<{ readonly targets: readonly ImportedTargetSummary[] }> {
  const rows: unknown = await database.all('SELECT name FROM imported_targets ORDER BY name')
  const names = array(rows).map((row) => string(fields(row).get('name')))
  const targets = await names.reduce<Promise<ImportedTargetSummary[]>>(async (done, name) => {
    const resolved = await done
    const summary = await getImportedTarget(database, name)
    return summary === null ? resolved : [...resolved, summary]
  }, Promise.resolve([]))
  return { targets }
}

/** Removes an imported target and all associated inventory, finding, and match rows. */
async function deleteImportedTarget(
  database: Database,
  rawName: unknown,
): Promise<{ readonly deleted: string }> {
  const name = validateTargetName(rawName)
  const existing: unknown = await database.get(
    'SELECT name FROM imported_targets WHERE name = ?',
    name,
  )
  if (existing === undefined) {
    throw new SettingsError(`Imported target "${name}" was not found.`, HTTP_NOT_FOUND)
  }
  const storageKey = importStorageKey(name)
  await database.batch(
    [
      { args: [name], sql: 'DELETE FROM imported_targets WHERE name = ?' },
      ...IMPORT_TABLES.map((table) => ({
        args: [storageKey],
        sql: `DELETE FROM ${table} WHERE repository = ?`,
      })),
    ],
    'immediate',
  )
  return { deleted: name }
}

export {
  deleteImportedTarget,
  importKind,
  importTarget,
  listImportedTargets,
  MAX_IMPORT_BODY_BYTES,
  MAX_IMPORT_FILE_BYTES,
  readBoundedTextFile,
  validateTargetName,
}
export type {
  ImportedImageSummary,
  ImportedTargetSummary,
  ImportKind,
  ImportRequest,
  OciSbomRunner,
}
