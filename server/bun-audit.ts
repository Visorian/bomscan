/*
 * Bun's own remediation plan for a bun.lock: `bun audit fix --dry-run --json` run on the files
 * bomscan stores (the lockfile, every workspace package.json, bunfig.toml and patches), with no
 * source files or node_modules. Bun 1.4.2 and newer plan transitive fixes inside every
 * dependent's range and name what blocks the rest. `bun audit --json` adds which advisories npm's
 * data, which both commands read, lists per package, so an advisory only OSV knows isn't taken
 * as covered by the plan.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, normalize, posix, sep } from 'node:path'

import { array, boolean, fields, parse, string } from '../shared/json.ts'
import { ProcessError, runProcess } from './run-process.ts'

/** The oldest Bun whose `bun audit fix --dry-run --json` reports blocked and unfixable packages. */
const BUN_MIN_VERSION = '1.4.2'
const RUN_TIMEOUT = 300_000
const MAX_OUTPUT = 64 * 1024 * 1024
const VERSION = /^(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)/u
const ADVISORY = /GHSA(?:-[\da-z]{4}){3}/u
// A blocker that is a manifest rather than a package, such as `package.json` or `web/package.json`.
const MANIFEST = /(?:^|\/)package\.json$/u

/** A Bun that can plan fixes. */
interface BunTool {
  readonly path: string
  readonly version: string
}

/** A version change Bun's plan makes inside the declared ranges. */
interface BunFix {
  readonly name: string
  readonly from: string
  readonly to: string
  /** Exact pins in a package.json the fix bumps. */
  readonly manifests: readonly string[]
  /** The fixed version is newer than bunfig's `minimumReleaseAge`; Bun applies it anyway. */
  readonly newerThanMinimumReleaseAge: boolean
}

/** What keeps a fix out of a version's range: a package that depends on it, or a manifest. */
interface BunBlocker {
  /** `name@version` of the dependent, or the path of a package.json. */
  readonly dependent: string
  readonly manifest: boolean
  readonly range: string
  /** Shipped inside the dependent's tarball, so neither an update nor an override reaches it. */
  readonly bundled: boolean
  /** An override in the root package.json that already holds it, as Bun prints it. */
  readonly override: string | null
}

interface BunBlocked {
  readonly name: string
  readonly from: string
  readonly to: string
  /** `bun audit fix --latest` applies the fix by raising a package.json range. */
  readonly latestFixes: boolean
  readonly blockers: readonly BunBlocker[]
}

interface BunUnfixable {
  readonly name: string
  readonly from: string
  readonly advisories: readonly string[]
}

/** A package Bun couldn't plan for, and why. */
interface BunIncomplete {
  readonly kind: 'manifestUnavailable' | 'unmatched' | 'unaudited' | 'vulnerableAfterInstall'
  readonly names: readonly string[]
  /** The version it names, when it names one. */
  readonly version: string | null
  readonly reason: string
}

interface BunPlan {
  readonly fixes: readonly BunFix[]
  readonly blocked: readonly BunBlocked[]
  readonly unfixable: readonly BunUnfixable[]
  readonly incomplete: readonly BunIncomplete[]
  /** Entries of the incomplete lists that name no package, so they may concern any of them. */
  readonly unattributed: readonly string[]
}

const incompleteKinds = [
  'manifestUnavailable',
  'unmatched',
  'unaudited',
  'vulnerableAfterInstall',
] as const

function optionalText(value: unknown): string | null {
  if (value === null || value === undefined) {
    return null
  }
  return typeof value === 'string' ? value : JSON.stringify(value)
}

function versionParts(version: string): readonly number[] | null {
  const groups = VERSION.exec(version)?.groups
  return groups === undefined
    ? null
    : [Number(groups['major']), Number(groups['minor']), Number(groups['patch'])]
}

/** Whether a Bun version is at least `BUN_MIN_VERSION`, comparing major, minor and patch. */
function supportsPlan(version: string): boolean {
  const found = versionParts(version)
  const least = versionParts(BUN_MIN_VERSION) ?? []
  if (found === null) {
    return false
  }
  const differing = found.findIndex((part, index) => part !== least[index])
  return differing === -1 || (found[differing] ?? 0) > (least[differing] ?? 0)
}

/**
 * The Bun that plans fixes: `BOMSCAN_BUN` if set, else the Bun running the server, which
 * package.json's `packageManager` pins, else `bun` on the PATH. Older than 1.4.2 is refused.
 */
async function provideBun(
  given = process.env['BOMSCAN_BUN'],
  running = process.versions['bun'] === undefined ? null : process.execPath,
): Promise<BunTool> {
  const path = given !== undefined && given !== '' ? given : (running ?? 'bun')
  const { stdout } = await runProcess(path, ['--version'], { timeout: RUN_TIMEOUT })
  const version = stdout.trim()
  if (!supportsPlan(version)) {
    throw new Error(
      `${path} is Bun ${version || 'of an unknown version'}; bun audit fix plans need ${BUN_MIN_VERSION} or newer. Set BOMSCAN_BUN to a newer Bun.`,
    )
  }
  return { path, version }
}

function fixOf(value: unknown): BunFix {
  const data = fields(value)
  return {
    from: string(data.get('from')),
    manifests: array(data.get('packageJson') ?? []).map((entry) => {
      const change = fields(entry)
      return `${string(change.get('file'))}: ${string(change.get('key'))} ${string(change.get('from'))} → ${string(change.get('to'))}`
    }),
    name: string(data.get('name')),
    newerThanMinimumReleaseAge: data.get('newerThanMinimumReleaseAge') === true,
    to: string(data.get('to')),
  }
}

function blockedOf(value: unknown): BunBlocked {
  const data = fields(value)
  return {
    blockers: array(data.get('blockers')).map((entry) => {
      const blocker = fields(entry)
      const dependent = string(blocker.get('dependent'))
      return {
        bundled: blocker.get('bundled') === true,
        dependent,
        manifest: MANIFEST.test(dependent),
        override: optionalText(blocker.get('override')),
        range: string(blocker.get('range')),
      }
    }),
    from: string(data.get('from')),
    latestFixes: boolean(data.get('latestFixes')),
    name: string(data.get('name')),
    to: string(data.get('to')),
  }
}

/** An incomplete entry: the packages it names, from `name` or `packages`, and its reason. */
function incompleteOf(kind: BunIncomplete['kind'], value: unknown): BunIncomplete | null {
  const data = fields(value)
  const name = data.get('name')
  const packages = data.get('packages')
  let names: string[] = []
  if (typeof name === 'string') {
    names = [name]
  } else if (Array.isArray(packages)) {
    names = packages.filter((entry): entry is string => typeof entry === 'string')
  }
  if (names.length === 0) {
    return null
  }
  const registry = optionalText(data.get('registry'))
  const reason = optionalText(data.get('reason'))
  return {
    kind,
    names,
    reason: [registry, reason].filter((part) => part !== null).join(': '),
    version: optionalText(data.get('from') ?? data.get('version')),
  }
}

/** Reads the JSON `bun audit fix --dry-run --json` prints. */
function parsePlan(output: string): BunPlan {
  const data = fields(parse(output))
  if (data.get('dryRun') !== true) {
    throw new TypeError('The output is not a bun audit fix dry run.')
  }
  const incomplete = incompleteKinds.flatMap((kind) =>
    array(data.get(kind) ?? []).map((entry) => ({ entry, kind })),
  )
  const read = incomplete.map(({ entry, kind }) => ({
    entry,
    kind,
    parsed: incompleteOf(kind, entry),
  }))
  return {
    blocked: array(data.get('blocked') ?? []).map((entry) => blockedOf(entry)),
    fixes: array(data.get('fixes') ?? []).map((entry) => fixOf(entry)),
    incomplete: read.flatMap(({ parsed }) => (parsed === null ? [] : [parsed])),
    unattributed: read
      .filter(({ parsed }) => parsed === null)
      .map(({ entry, kind }) => `${kind}: ${JSON.stringify(entry)}`),
    unfixable: array(data.get('unfixable') ?? []).map((entry) => {
      const unfixable = fields(entry)
      return {
        advisories: array(unfixable.get('advisories') ?? []).map((id) => string(id)),
        from: string(unfixable.get('from')),
        name: string(unfixable.get('name')),
      }
    }),
  }
}

/** Reads `bun audit --json`: the GHSA ids npm's advisory data lists, by package name. */
function parseAdvisories(output: string): Map<string, ReadonlySet<string>> {
  const advisories = new Map<string, ReadonlySet<string>>()
  for (const [name, entries] of fields(parse(output))) {
    const ids = array(entries).flatMap((entry) => {
      const url = fields(entry).get('url')
      const found = typeof url === 'string' ? ADVISORY.exec(url)?.[0] : undefined
      return found === undefined ? [] : [found]
    })
    advisories.set(name, new Set(ids))
  }
  return advisories
}

/** The JSON a Bun command printed, which it also prints on exit code 1 while advisories remain. */
async function bunJson(
  bun: BunTool,
  args: readonly string[],
  cwd: string,
  home: string,
): Promise<string> {
  // No server environment: a bunfig.toml reads `$VARIABLES` for registry tokens.
  const environment = { HOME: home, NO_COLOR: '1', PATH: process.env['PATH'] ?? '' }
  try {
    return (
      await runProcess(bun.path, args, {
        cwd,
        environment,
        maxBuffer: MAX_OUTPUT,
        timeout: RUN_TIMEOUT,
      })
    ).stdout
  } catch (error) {
    if (
      error instanceof ProcessError &&
      error.exitCode !== null &&
      error.stdout.trim().startsWith('{')
    ) {
      return error.stdout
    }
    if (error instanceof ProcessError) {
      const reason = error.timedOut
        ? 'it timed out'
        : (error.stderr.split('\n').find((line) => line.startsWith('error:')) ??
          error.stderr.trim().split('\n').at(-1) ??
          error.message)
      throw new Error(
        `bun ${args.slice(0, 2).join(' ')} failed: ${reason.replaceAll(`${cwd}/`, '')}`,
        {
          cause: error,
        },
      )
    }
    throw error
  }
}

/** A file written below the temporary tree, which must not leave it. */
function inside(root: string, path: string): string {
  const relative = normalize(path)
  if (isAbsolute(relative) || relative === '..' || relative.startsWith(`..${sep}`)) {
    throw new Error(`${path} leaves the repository.`)
  }
  return join(root, relative)
}

/** The raw outputs of one audit, as stored. */
interface AuditOutput {
  readonly plan: string
  readonly advisories: string
}

/**
 * Runs `bun audit --json` and `bun audit fix --dry-run --json` beside `lockfilePath`, on the
 * lockfile and its context written at their repository paths in a private temporary tree.
 * Nothing is installed and no script runs; Bun reads npm's advisory and registry endpoints.
 */
async function auditLockfile(
  bun: BunTool,
  lockfilePath: string,
  lockfile: string,
  context: readonly { readonly path: string; readonly content: string }[],
): Promise<AuditOutput> {
  const root = await mkdtemp(join(tmpdir(), 'bomscan-audit-'))
  try {
    const tree = join(root, 'tree')
    await Promise.all(
      [{ content: lockfile, path: lockfilePath }, ...context].map(async (file) => {
        const target = inside(tree, file.path)
        await mkdir(dirname(target), { recursive: true })
        await writeFile(target, file.content)
      }),
    )
    const cwd = inside(tree, posix.dirname(lockfilePath))
    const home = join(root, 'home')
    await mkdir(home)
    const advisories = await bunJson(bun, ['audit', '--json'], cwd, home)
    const plan = await bunJson(
      bun,
      ['audit', 'fix', '--dry-run', '--json', '--ignore-scripts'],
      cwd,
      home,
    )
    // Read both now, so output that isn't what bomscan reads fails the run instead of the page.
    parseAdvisories(advisories)
    parsePlan(plan)
    return { advisories, plan }
  } finally {
    await rm(root, { force: true, recursive: true })
  }
}

export { auditLockfile, BUN_MIN_VERSION, parseAdvisories, parsePlan, provideBun, supportsPlan }
export type {
  AuditOutput,
  BunBlocked,
  BunBlocker,
  BunFix,
  BunIncomplete,
  BunPlan,
  BunTool,
  BunUnfixable,
}
