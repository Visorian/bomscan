/*
 * The one osv-scanner bomscan runs, pinned by version and checksum, so lockfiles and images are
 * read by the same extractors.
 */
import { createHash, randomUUID } from 'node:crypto'
import { chmod, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, normalize, sep } from 'node:path'

import { OSV_SCANNER_VERSION } from '@visorian/bomscan-matching'

import { array, fields, parse, string } from '../shared/json.ts'
import type { NodeAdvisorySource } from './node-advisories.ts'
import { ProcessError, runProcess } from './run-process.ts'

/**
 * The pinned release. Its Linux binary for the host's architecture, by Node's name for it, is
 * downloaded and checked against that binary's checksum.
 */
const OSV_SCANNER = {
  linux: {
    arm64: {
      asset: 'osv-scanner_linux_arm64',
      sha256: '883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc',
    },
    x64: {
      asset: 'osv-scanner_linux_amd64',
      sha256: '57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f',
    },
  },
  version: OSV_SCANNER_VERSION,
} as const

const DOWNLOAD_TIMEOUT = 300_000
const SCAN_TIMEOUT = 120_000
// Matching asks OSV about every package; a large monorepo with several images takes a while.
const MATCH_TIMEOUT = 900_000
// 0 finds no vulnerabilities and 1 finds some; 128 finds no packages at all.
const FOUND = 1
const MAX_OUTPUT = 256 * 1024 * 1024
// osv-scanner exits with 128 when the file holds no packages, such as a lockfile of only links.
const NO_PACKAGES = 128
const VERSION_LINE = /^osv-scanner version: (?<version>\S+)$/mu
const ERROR_LINE = /^(?:Error|could not)/u
/**
 * A Yarn Berry entry whose first descriptor has a dist-tag, such as `node-gyp@npm:latest`, and names
 * the package the entry resolves to. An alias resolves to another package, or names its target before
 * a second `@`. The first lookahead leaves out versions and ranges, but not tags such as `7-next`.
 */
const BERRY_TAG =
  /^"(?<name>@?[^@"\n]+)@npm:(?!v?(?:\d+|[Xx])(?:\.(?:\d+|[*Xx])){0,2}[ ",|]|v?\d+(?:\.\d+){2}[+-])(?=[\dA-Za-z][^@",\n]*(?:,[^"\n]*)?":\r?\n {2}version: .+\r?\n {2}resolution: "\k<name>@npm:)/gmu

/** Where a release binary is downloaded from, and the checksum it and its cached copy must have. */
interface OsvScannerRelease {
  readonly url: string
  readonly sha256: string
}

/** A ready osv-scanner binary. */
interface OsvScanner {
  readonly path: string
  /**
   * A directory of OSV's offline databases (`osv-scalibr/<ecosystem>/all.zip`) to match against
   * instead of api.osv.dev, for runs that must get the same advisories each time, such as tests.
   */
  readonly advisoryDatabase?: string
  /**
   * Node.js core advisories to match `pkg:generic/node@<version>` components against instead of
   * the live feeds. When `advisoryDatabase` is set without `nodeAdvisories`, matching stays
   * offline and uses an empty Node.js advisory list.
   */
  readonly nodeAdvisories?: NodeAdvisorySource
}

/** A file to match, at its path below the scan directory. */
interface MatchFile {
  readonly path: string
  readonly content: string
}

/** One package osv-scanner reports for a lockfile. */
interface ScannedPackage {
  readonly ecosystem: string
  readonly name: string
  readonly version: string
  readonly purl: string | null
  /** Dependency groups the lockfile records, such as `dev` or `optional`. */
  readonly groups: readonly string[]
}

async function sha256(path: string): Promise<string | null> {
  try {
    return createHash('sha256')
      .update(await readFile(path))
      .digest('hex')
  } catch {
    return null
  }
}

async function assertVersion(path: string): Promise<void> {
  const { stdout } = await runProcess(path, ['--version'], { timeout: SCAN_TIMEOUT })
  const found = VERSION_LINE.exec(stdout)?.groups?.['version']
  if (found !== OSV_SCANNER.version) {
    throw new Error(
      `${path} is osv-scanner ${found ?? 'of an unknown version'}; bomscan needs ${OSV_SCANNER.version}.`,
    )
  }
}

/** The pinned Linux release binary for `arch`, which is `process.arch`'s name for it. */
function osvScannerRelease(
  platform: string = process.platform,
  arch: string = process.arch,
): OsvScannerRelease {
  const binary =
    platform === 'linux' && (arch === 'arm64' || arch === 'x64')
      ? OSV_SCANNER.linux[arch]
      : undefined
  if (binary === undefined) {
    throw new Error(
      `bomscan pins osv-scanner ${OSV_SCANNER.version} for linux/amd64 and linux/arm64 only, not ${platform}/${arch}. Set BOMSCAN_OSV_SCANNER to an osv-scanner ${OSV_SCANNER.version} binary, such as nixpkgs#osv-scanner.`,
    )
  }
  return {
    sha256: binary.sha256,
    url: `https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER.version}/${binary.asset}`,
  }
}

async function download(target: string, release: OsvScannerRelease): Promise<void> {
  const response = await fetch(release.url, { signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT) })
  if (!response.ok) {
    await response.body?.cancel()
    throw new Error(
      `Downloading osv-scanner ${OSV_SCANNER.version} failed with ${response.status}.`,
    )
  }
  const binary = Buffer.from(await response.arrayBuffer())
  const digest = createHash('sha256').update(binary).digest('hex')
  if (digest !== release.sha256) {
    throw new Error(`The downloaded osv-scanner has checksum ${digest}, not the pinned one.`)
  }
  const partial = `${target}.${randomUUID()}`
  await writeFile(partial, binary, { mode: 0o700 })
  await rename(partial, target)
}

/**
 * The pinned osv-scanner: `BOMSCAN_OSV_SCANNER` if set, such as one built by Nix, after checking
 * its version; else the host's release binary in `directory`, downloaded and checked on first use.
 * A cached file with another checksum never runs and is downloaded again.
 */
async function provideOsvScanner(
  directory: string,
  given = process.env['BOMSCAN_OSV_SCANNER'],
  release?: OsvScannerRelease,
): Promise<OsvScanner> {
  if (given !== undefined && given !== '') {
    await assertVersion(given)
    return { path: given }
  }
  const pinned = release ?? osvScannerRelease()
  const target = join(directory, `osv-scanner-${OSV_SCANNER.version}`)
  if ((await sha256(target)) !== pinned.sha256) {
    await mkdir(directory, { mode: 0o700, recursive: true })
    await download(target, pinned)
  }
  await chmod(target, 0o700)
  await assertVersion(target)
  return { path: target }
}

function packagesOf(output: string): ScannedPackage[] {
  return array(fields(parse(output)).get('results') ?? []).flatMap((result) =>
    array(fields(result).get('packages') ?? []).map((entry) => {
      const data = fields(entry)
      const found = fields(data.get('package'))
      const purl = found.get('purl')
      return {
        ecosystem: string(found.get('ecosystem')),
        groups: array(data.get('dependency_groups') ?? []).map((group) => string(group)),
        name: string(found.get('name')),
        purl: typeof purl === 'string' && purl !== '' ? purl : null,
        version: string(found.get('version') ?? ''),
      }
    }),
  )
}

/**
 * The content the scanner gets for a file. osv-scanner 2.8.1 takes the dist-tag of a Yarn Berry entry
 * for an alias and names the package after the tag. Without `npm:`, it keeps the package's name.
 */
function scannerInput(path: string, content: string): string {
  return basename(path) === 'yarn.lock' ? content.replaceAll(BERRY_TAG, '"$<name>@') : content
}

/** The scanner's own reason for a failure, without the temporary directory it wrote to. */
function failure(error: ProcessError, directory: string): string {
  const lines = error.stderr.split('\n')
  const reason =
    lines.find((line) => ERROR_LINE.test(line)) ?? lines.findLast((line) => line !== '')
  return (reason ?? error.message)
    .replaceAll(`${directory.slice(1)}/`, '')
    .replaceAll(`${directory}/`, '')
}

class ScanError extends Error {
  public constructor(path: string, reason: string) {
    super(`osv-scanner ${OSV_SCANNER.version} could not read ${path}: ${reason}`)
    this.name = 'ScanError'
  }
}

/**
 * The packages osv-scanner extracts from one lockfile, written at its repository `path` in a
 * private temporary directory. Extraction runs offline; matching advisories is a separate step.
 */
async function scanLockfile(
  scanner: OsvScanner,
  path: string,
  content: string,
  signal?: AbortSignal,
): Promise<ScannedPackage[]> {
  const relative = normalize(path)
  if (isAbsolute(relative) || relative === '..' || relative.startsWith(`..${sep}`)) {
    throw new ScanError(path, 'the path leaves the repository')
  }
  const directory = await mkdtemp(join(tmpdir(), 'bomscan-lockfile-'))
  try {
    const file = join(directory, relative)
    await mkdir(dirname(file), { recursive: true })
    await writeFile(file, scannerInput(file, content))
    const { stdout } = await runProcess(
      scanner.path,
      [
        'scan',
        'source',
        '--format=json',
        '--all-packages',
        '--offline',
        '--x-disable-plugins=vulnmatch/osvlocal',
        '--no-call-analysis=all',
        // The empty prefix keeps a colon in the path from naming an extractor.
        `--lockfile=:${file}`,
      ],
      { maxBuffer: MAX_OUTPUT, signal, timeout: SCAN_TIMEOUT },
    ).catch((error: unknown) => {
      if (!(error instanceof ProcessError) || (error.exitCode === null && !error.timedOut)) {
        // A scanner that couldn't start says nothing about the file.
        throw error
      }
      if (error.exitCode === NO_PACKAGES) {
        return { stdout: '{}' }
      }
      throw new ScanError(path, error.timedOut ? 'the scan timed out' : failure(error, directory))
    })
    return packagesOf(stdout)
  } finally {
    await rm(directory, { force: true, recursive: true })
  }
}

/** A failed match, so the findings it would replace stay. */
function matchError(reason: string): Error {
  return new Error(`osv-scanner ${OSV_SCANNER.version} could not match against OSV: ${reason}`)
}

function relativePath(path: string, directory: string): string {
  return path.startsWith(`${directory}/`) ? path.slice(directory.length + 1) : path
}

/** The output with each result's source path relative to the scan directory. */
function relativeResults(output: string, directory: string): unknown {
  const data = fields(parse(output))
  const results = array(data.get('results') ?? []).map((value) => {
    const result = fields(value)
    const source = fields(result.get('source'))
    const path = relativePath(string(source.get('path')), directory)
    return Object.assign(Object.fromEntries(result), {
      source: Object.assign(Object.fromEntries(source), { path }),
    })
  })
  return Object.assign(Object.fromEntries(data), { results })
}

/**
 * Matches lockfiles and CycloneDX SBOMs against OSV in one osv-scanner run, `scan source --format
 * json --all-packages` with each file as `--lockfile`. The
 * files are written at their paths in a private temporary directory, and the output names them by
 * those paths. A run that fails, or that `signal` stops, throws.
 */
async function matchFiles(
  scanner: OsvScanner,
  files: readonly MatchFile[],
  signal?: AbortSignal,
): Promise<unknown> {
  if (files.length === 0) {
    return { results: [] }
  }
  const directory = await mkdtemp(join(tmpdir(), 'bomscan-match-'))
  try {
    const paths = await Promise.all(
      files.map(async (file) => {
        const relative = normalize(file.path)
        if (isAbsolute(relative) || relative === '..' || relative.startsWith(`..${sep}`)) {
          throw matchError(`${file.path} leaves the scan directory`)
        }
        const target = join(directory, relative)
        await mkdir(dirname(target), { recursive: true })
        await writeFile(target, scannerInput(target, file.content))
        return target
      }),
    )
    const offline = scanner.advisoryDatabase
    const { stdout } = await runProcess(
      scanner.path,
      [
        'scan',
        'source',
        '--format=json',
        '--all-packages',
        '--verbosity=error',
        '--no-call-analysis=all',
        '--no-resolve',
        ...(offline === undefined ? [] : ['--offline-vulnerabilities']),
        ...paths.map((path) => `--lockfile=:${path}`),
      ],
      {
        env: offline === undefined ? {} : { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: offline },
        maxBuffer: MAX_OUTPUT,
        signal,
        timeout: MATCH_TIMEOUT,
      },
    ).catch((error: unknown) => {
      if (error instanceof ProcessError && error.exitCode === FOUND) {
        return { stdout: error.stdout }
      }
      if (error instanceof ProcessError && error.exitCode === NO_PACKAGES) {
        return { stdout: '{"results":[]}' }
      }
      if (error instanceof ProcessError) {
        throw matchError(error.timedOut ? 'the run timed out' : failure(error, directory))
      }
      throw matchError(error instanceof Error ? error.message : String(error))
    })
    return relativeResults(stdout, directory)
  } finally {
    await rm(directory, { force: true, recursive: true })
  }
}

export { OSV_SCANNER, ScanError, matchFiles, osvScannerRelease, provideOsvScanner, scanLockfile }
export type { MatchFile, OsvScanner, ScannedPackage }
