/*
 * `bun run import`: imports local SBOM files, JSON manifests (file or stdin), or remote OCI
 * image/SBOM artifact references directly into bomscan's database (`BOMSCAN_DATA_DIR/bomscan.db`
 * or `<repoRoot>/.data/bomscan.db`), without needing the HTTP server running.
 */
import { fileURLToPath } from 'node:url'

import { engineFromEnvironment } from '../server/computed-engine.ts'
import { dataDirectory } from '../server/data-dir.ts'
import { openDatabase } from '../server/database.ts'
import {
  deleteImportedTarget,
  importTarget,
  listImportedTargets,
  MAX_IMPORT_FILE_BYTES,
  readBoundedTextFile,
} from '../server/import-targets.ts'
import type { ImportRequest } from '../server/import-targets.ts'
import { provideOsvScanner } from '../server/osv-scanner.ts'
import { fields, parse } from '../shared/json.ts'

const USAGE_EXIT = 2
const ERROR_EXIT = 1

class CliUsageError extends Error {
  public constructor(message: string) {
    super(message)
    this.name = 'CliUsageError'
  }
}

interface ParsedCliOptions {
  readonly mode: 'help' | 'list' | 'delete' | 'import'
  readonly target?: string
  readonly deleteName?: string
  readonly manifest?: string
  readonly files: readonly string[]
  readonly images: readonly string[]
  readonly sbomRefs: readonly string[]
  readonly publicKeys: readonly string[]
  readonly sbomRepo?: string
  readonly platform?: string
  readonly scanMissing?: boolean
  readonly match?: boolean
}

const USAGE_TEXT = `Usage:
  bun run import --target <name> [--file <path>]... [--image <ref>]... [--sbom-ref <ref>]... [options]
  bun run import --manifest <path|-> [--target <name>] [options]
  bun run import --list
  bun run import --delete <name>

Options:
  --target <name>          Target name (^[a-z0-9][a-z0-9._/-]*$)
  --file <path>            Local CycloneDX or bomscan.sboms/v1 file (repeatable; optional service=path)
  --image <ref>            Remote OCI image reference (repeatable; optional service=ref)
  --sbom-ref <ref>         Remote OCI SBOM/bundle/attestation reference (repeatable; optional service=ref)
  --manifest <path|->      JSON manifest file or '-' to read manifest JSON from stdin
  --public-key <pem-path>  PEM public key file for Sigstore DSSE verification (repeatable)
  --sbom-repo <repo>       Digest-tagged OCI SBOM fallback repository (<repo>:sha256-<hex>)
  --platform <os/arch>     Target image platform (default linux/amd64)
  --scan-missing           Scan images without OCI SBOMs (unsigned mode only)
  --no-match               Skip OSV matching after importing
  --list                   List imported targets as JSON
  --delete <name>          Remove an imported target and all associated inventory and findings
  --help, -h               Show this help
`

function takeValue(args: readonly string[], index: number, flag: string): string {
  const value = args[index + 1]
  if (value === undefined || value === '') {
    throw new CliUsageError(`${flag} requires a value.`)
  }
  return value
}

function parseImportArgs(args: readonly string[]): ParsedCliOptions {
  if (args.length === 0) {
    throw new CliUsageError('No arguments given. Pass --help for usage.')
  }
  let target: string | undefined
  let deleteName: string | undefined
  let manifest: string | undefined
  let sbomRepo: string | undefined
  let platform: string | undefined
  let scanMissing: boolean | undefined
  let match: boolean | undefined
  let list = false
  let help = false
  const files: string[] = []
  const images: string[] = []
  const sbomRefs: string[] = []
  const publicKeys: string[] = []

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]
    if (arg === undefined) {
      continue
    }
    if (arg === '--help' || arg === '-h') {
      help = true
    } else if (arg === '--list') {
      list = true
    } else if (arg === '--scan-missing') {
      scanMissing = true
    } else if (arg === '--no-match') {
      match = false
    } else if (arg === '--target') {
      target = takeValue(args, i, '--target')
      i += 1
    } else if (arg === '--delete') {
      deleteName = takeValue(args, i, '--delete')
      i += 1
    } else if (arg === '--manifest') {
      manifest = takeValue(args, i, '--manifest')
      i += 1
    } else if (arg === '--file') {
      files.push(takeValue(args, i, '--file'))
      i += 1
    } else if (arg === '--image') {
      images.push(takeValue(args, i, '--image'))
      i += 1
    } else if (arg === '--sbom-ref') {
      sbomRefs.push(takeValue(args, i, '--sbom-ref'))
      i += 1
    } else if (arg === '--public-key') {
      publicKeys.push(takeValue(args, i, '--public-key'))
      i += 1
    } else if (arg === '--sbom-repo') {
      sbomRepo = takeValue(args, i, '--sbom-repo')
      i += 1
    } else if (arg === '--platform') {
      platform = takeValue(args, i, '--platform')
      i += 1
    } else {
      throw new CliUsageError(`Unknown argument: ${arg}`)
    }
  }

  if (help) {
    return { files, images, mode: 'help', publicKeys, sbomRefs }
  }
  const modeCount =
    (list ? 1 : 0) +
    (deleteName === undefined ? 0 : 1) +
    (manifest !== undefined || files.length > 0 || images.length > 0 || sbomRefs.length > 0 ? 1 : 0)
  if (list && modeCount === 1) {
    return { files, images, mode: 'list', publicKeys, sbomRefs }
  }
  if (deleteName !== undefined && modeCount === 1) {
    return { deleteName, files, images, mode: 'delete', publicKeys, sbomRefs }
  }
  if (list || deleteName !== undefined) {
    throw new CliUsageError('--list and --delete cannot be combined with import flags.')
  }
  if (
    manifest === undefined &&
    files.length === 0 &&
    images.length === 0 &&
    sbomRefs.length === 0
  ) {
    throw new CliUsageError('Provide --manifest, --file, --image, or --sbom-ref.')
  }
  if (manifest === undefined && target === undefined) {
    throw new CliUsageError('--target is required unless specified in --manifest.')
  }
  return {
    files,
    images,
    ...(manifest === undefined ? {} : { manifest }),
    ...(match === undefined ? {} : { match }),
    mode: 'import',
    ...(platform === undefined ? {} : { platform }),
    publicKeys,
    sbomRefs,
    ...(sbomRepo === undefined ? {} : { sbomRepo }),
    ...(scanMissing === undefined ? {} : { scanMissing }),
    ...(target === undefined ? {} : { target }),
  }
}

async function readStdinBounded(): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of process.stdin) {
    const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))
    size += part.length
    if (size > MAX_IMPORT_FILE_BYTES) {
      throw new CliUsageError(`Manifest on stdin exceeds ${MAX_IMPORT_FILE_BYTES}-byte limit.`)
    }
    chunks.push(part)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return []
  }
  return value.filter((entry): entry is string => typeof entry === 'string')
}

async function readBoundedManifestFile(path: string): Promise<string> {
  try {
    return await readBoundedTextFile(path, MAX_IMPORT_FILE_BYTES, 'Manifest')
  } catch (error) {
    throw new CliUsageError(error instanceof Error ? error.message : String(error))
  }
}

async function buildImportPayload(options: ParsedCliOptions): Promise<ImportRequest> {
  let manifestEntries: ReadonlyMap<string, unknown> = new Map()
  if (options.manifest !== undefined) {
    const text =
      options.manifest === '-'
        ? await readStdinBounded()
        : await readBoundedManifestFile(options.manifest)
    let raw: unknown
    try {
      raw = parse(text)
    } catch {
      throw new CliUsageError(`Manifest "${options.manifest}" is not valid JSON.`)
    }
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new CliUsageError(`Manifest "${options.manifest}" must be a JSON object.`)
    }
    manifestEntries = fields(raw)
  }

  const baseObject = Object.fromEntries(manifestEntries)
  const manifestTarget = manifestEntries.get('target')
  const target = options.target ?? (typeof manifestTarget === 'string' ? manifestTarget : '')
  if (target === '') {
    throw new CliUsageError('--target is required (or set "target" in the manifest).')
  }

  const existingFiles = stringArray(manifestEntries.get('files'))
  const existingImages = stringArray(manifestEntries.get('images'))
  const existingSbomRefs = stringArray(manifestEntries.get('sbomReferences'))
  const existingKeys = stringArray(manifestEntries.get('publicKeys'))

  return {
    ...baseObject,
    ...(existingFiles.length > 0 || options.files.length > 0
      ? { files: [...existingFiles, ...options.files] }
      : {}),
    ...(existingImages.length > 0 || options.images.length > 0
      ? { images: [...existingImages, ...options.images] }
      : {}),
    ...(options.match === undefined ? {} : { match: options.match }),
    ...(options.platform === undefined ? {} : { platform: options.platform }),
    ...(existingKeys.length > 0 || options.publicKeys.length > 0
      ? { publicKeys: [...existingKeys, ...options.publicKeys] }
      : {}),
    ...(existingSbomRefs.length > 0 || options.sbomRefs.length > 0
      ? { sbomReferences: [...existingSbomRefs, ...options.sbomRefs] }
      : {}),
    ...(options.sbomRepo === undefined ? {} : { sbomRepo: options.sbomRepo }),
    ...(options.scanMissing === undefined ? {} : { scanMissing: options.scanMissing }),
    target,
  }
}

async function runImportCli(args: readonly string[]): Promise<number> {
  let options: ParsedCliOptions
  try {
    options = parseImportArgs(args)
  } catch (error) {
    if (error instanceof CliUsageError) {
      process.stderr.write(`${error.message}\n`)
      return USAGE_EXIT
    }
    throw error
  }
  if (options.mode === 'help') {
    process.stdout.write(USAGE_TEXT)
    return 0
  }

  const root = fileURLToPath(new URL('..', import.meta.url))
  const data = dataDirectory(root)
  const database = await openDatabase(`${data}/bomscan.db`)
  try {
    if (options.mode === 'list') {
      const result = await listImportedTargets(database)
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
      return 0
    }
    if (options.mode === 'delete') {
      const result = await deleteImportedTarget(database, options.deleteName)
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
      return 0
    }
    const payload = await buildImportPayload(options)
    const engine = engineFromEnvironment(root, data)
    const result = await importTarget(
      {
        database,
        engine,
        scanner: async () => await provideOsvScanner(`${data}/tools`),
      },
      payload,
    )
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    return 0
  } catch (error) {
    const exitCode = error instanceof CliUsageError ? USAGE_EXIT : ERROR_EXIT
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    return exitCode
  } finally {
    await database.close()
  }
}

if (import.meta.main) {
  process.exitCode = await runImportCli(process.argv.slice(2))
}

export { CliUsageError, parseImportArgs, runImportCli }
