/*
 * One read-only remediation per finding. A bun.lock finding follows Bun's own plan (`bun audit fix
 * --dry-run`) and the shared workflow's `security-fixes/bun` branch; other lockfiles get what OSV's
 * fixed versions support and the ecosystem's update command; image packages name the fixed
 * version, and for a package a binary or another package bundles, where the SBOM found it. What
 * bomscan can't establish stays unknown with the reason, never "no fix".
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { firstFix } from '../shared/fixed-versions.ts'
import type { FixedIn } from '../shared/fixed-versions.ts'
import type { AffectedRange, FindingLocation, PackageIdentity } from '../shared/osv-findings.ts'
import type {
  Remediation,
  RemediationBranch,
  RemediationState,
  RemediationStep,
} from '../shared/remediation-model.ts'
import { branchFix, lockfileEcosystems, lockState } from './branch-fixes.ts'
import type { BranchLockfiles, LockState } from './branch-fixes.ts'
import { parseAdvisories, parsePlan } from './bun-audit.ts'
import type { BunBlocked, BunPlan } from './bun-audit.ts'
import { dependencyChains } from './bun-lock.ts'
import { imageInventory, storedComponents } from './image-inventory.ts'
import { identityOf, originOf, pathsOf } from './inventory.ts'
import type { Origin } from './inventory.ts'
import { blobText, repositorySnapshots } from './lockfile-store.ts'
import { isOsEcosystem, normalizedVersion, packageKey } from './package-identity.ts'
import { storedAudits, storedSecurityBranches } from './remediation-store.ts'
import type { SecurityBranch, StoredAudit } from './remediation-store.ts'
import type { ScannedBuild } from './scanned-build.ts'
import { calledFor, SECURITY_BRANCH } from './security-fixes.ts'

/** What a finding brings to its remediation. */
interface RemediationFinding extends PackageIdentity {
  readonly advisory: string
  readonly ids: readonly string[]
  readonly fixed: readonly string[]
  readonly soleFix: string | null
  /** OSV's affected ranges, so a fix that a later range holds again isn't named. */
  readonly ranges: readonly AffectedRange[] | null
  readonly locations: readonly FindingLocation[]
  readonly branch: ReturnType<typeof branchFix> | null
}

/** Bun's stored plan for one bun.lock, or why there is none. */
type AuditState =
  | {
      readonly status: 'planned'
      readonly plan: BunPlan
      readonly advisories: ReadonlyMap<string, ReadonlySet<string>>
      readonly bun: string
      readonly ranAt: number
      /** Why the latest run failed, when the plan is from an earlier one of the same content. */
      readonly error: string | null
    }
  | { readonly status: 'failed'; readonly error: string }

/** Where an image's SBOM found a package. */
interface ImagePlace {
  readonly service: string
  readonly origin: Origin
  readonly paths: readonly string[]
}

/** Everything about a repository that its findings' remediations read. */
interface RemediationContext {
  readonly repository: string
  readonly position: ScannedBuild | null
  readonly lockfiles: BranchLockfiles
  /** The default branch's bun.lock contents, by path, for the chains to a blocked package. */
  readonly bunLocks: ReadonlyMap<string, string>
  readonly audits: ReadonlyMap<string, AuditState>
  /** The bun.lock paths the shared workflow covers; empty when the repository doesn't call it. */
  readonly securityPaths: readonly string[]
  readonly securityBranches: ReadonlyMap<string, SecurityBranch>
  /** Where the images' SBOMs found each package version. */
  readonly imagePlaces: ReadonlyMap<string, readonly ImagePlace[]>
}

/** The hardest state first: the primary state of a finding is its hardest step. */
const hardness: Readonly<Record<RemediationState, number>> = {
  blocked: 2,
  bundled: 4,
  'fix-published': 5,
  fixable: 6,
  'fixed-on-branch': 8,
  image: 3,
  'no-fix': 0,
  'security-branch': 7,
  unknown: 1,
}

/** Origins the image's OS package database or base image accounts for. */
const baseOrigins: ReadonlySet<Origin> = new Set(['os', 'base-image'])

const SAFE_PATH = /^[\w./-]+$/u
const LEADING_V = /^v/u
const SHORT_SHA = 7
const SHOWN_PATHS = 3
const text = new Intl.Collator('en')
const OSV = 'OSV'

function step(
  state: RemediationState,
  lockfile: string | null,
  summary: string,
  extra: Partial<Omit<RemediationStep, 'state' | 'lockfile' | 'summary'>> = {},
): RemediationStep {
  return {
    branch: null,
    chains: [],
    command: null,
    plannedAt: null,
    snippet: null,
    source: OSV,
    target: null,
    ...extra,
    lockfile,
    state,
    summary,
  }
}

/** A command run in the lockfile's directory, from the repository root. */
function inDirectory(lockfile: string, command: string): string {
  const directory = posix.dirname(lockfile)
  if (directory === '.') {
    return command
  }
  const quoted = SAFE_PATH.test(directory)
    ? directory
    : `'${directory.replaceAll("'", String.raw`'\''`)}'`
  return `cd ${quoted} && ${command}`
}

/**
 * The step when no fixed version is known to follow the affected one: no fix when OSV establishes
 * that, unknown when bomscan can't order the versions; `prefix` says where the package comes from.
 */
function unfixedStep(
  finding: RemediationFinding,
  fix: Exclude<FixedIn, { readonly state: 'available' }>,
  lockfile: string | null,
  prefix = '',
): RemediationStep {
  if (fix.state === 'unknown') {
    return step('unknown', lockfile, `${prefix}${fix.reason}`)
  }
  const reason =
    finding.fixed.length === 0
      ? `OSV lists no fixed version for ${finding.advisory}, so there is nothing to update to.`
      : fix.reason
  return step('no-fix', lockfile, `${prefix}${reason}`)
}

/** The ecosystem's own update command for a non-bun lockfile, and what it can't check. */
function updateCommand(
  lockfile: string,
  finding: RemediationFinding,
  target: string,
): string | null {
  const { name } = finding
  switch (posix.basename(lockfile)) {
    case 'package-lock.json':
    case 'npm-shrinkwrap.json': {
      return 'npm audit fix'
    }
    case 'pnpm-lock.yaml': {
      return 'pnpm audit --fix && pnpm install'
    }
    case 'yarn.lock': {
      return `yarn up --recursive ${name}`
    }
    case 'go.mod': {
      return name === 'stdlib' || name === 'toolchain'
        ? null
        : `go get ${name}@v${target.replace(LEADING_V, '')} && go mod tidy`
    }
    case 'Cargo.lock': {
      return `cargo update --package ${name}@${finding.version} --precise ${target}`
    }
    case 'Gemfile.lock': {
      return `bundle update --conservative ${name}`
    }
    case 'composer.lock': {
      return `composer update --with-dependencies ${name}`
    }
    case 'poetry.lock': {
      return `poetry update ${name}`
    }
    case 'uv.lock': {
      return `uv lock --upgrade-package ${name}`
    }
    default: {
      return null
    }
  }
}

/** A non-bun lockfile: OSV's fixed version and the ecosystem's update command. */
function osvStep(lockfile: string, finding: RemediationFinding): RemediationStep {
  const fix = firstFix(finding)
  if (fix.state !== 'available') {
    return unfixedStep(finding, fix, lockfile)
  }
  const target = fix.version
  const command = updateCommand(lockfile, finding, target)
  const file = posix.basename(lockfile)
  let summary = `OSV lists ${target} as fixed. Whether ${target} fits every dependent's range in ${file} isn't checked, so the update may need a direct dependency raised.`
  if (command === null) {
    summary =
      finding.ecosystem === 'Go' && (finding.name === 'stdlib' || finding.name === 'toolchain')
        ? `Build with Go ${target} or newer; the standard library ships with the toolchain.`
        : `OSV lists ${target} as fixed. bomscan has no update command for ${file}.`
  } else if (file === 'yarn.lock') {
    summary += ' The command needs Yarn 2 or newer; Yarn 1 needs a resolutions entry.'
  }
  return step('fix-published', lockfile, summary, {
    command: command === null ? null : inDirectory(lockfile, command),
    target,
  })
}

function nameOf(dependent: string): string {
  const at = dependent.lastIndexOf('@')
  return at > 0 ? dependent.slice(0, at) : dependent
}

/** A blocked package: the chains to it, and `--latest` or an `overrides` snippet. */
function blockedStep(
  lockfile: string,
  finding: RemediationFinding,
  blocked: BunBlocked,
  lock: string | undefined,
  source: Pick<RemediationStep, 'source' | 'plannedAt'>,
): RemediationStep {
  const target = `${finding.name}@${finding.version}`
  const packages = blocked.blockers.filter((blocker) => !blocker.manifest)
  const manifests = blocked.blockers.filter((blocker) => blocker.manifest)
  const found =
    lock === undefined
      ? new Map<string, readonly string[]>()
      : dependencyChains(
          lock,
          target,
          packages.map((blocker) => blocker.dependent),
        )
  const chains = [
    ...manifests.map((blocker) => [blocker.dependent, target]),
    ...packages.map((blocker) => found.get(blocker.dependent) ?? [blocker.dependent, target]),
  ]
  const ranges = blocked.blockers
    .map((blocker) => `${blocker.dependent} wants ${blocker.range}`)
    .join('; ')
  const held = blocked.blockers
    .filter((blocker) => blocker.override !== null)
    .map(
      (blocker) => ` An override already holds it for ${blocker.dependent}: ${blocker.override}.`,
    )
    .join('')
  const base = `Bun's fix is ${blocked.to}, but ${ranges}.${held}`
  if (blocked.latestFixes) {
    return step(
      'blocked',
      lockfile,
      `${base} bun audit fix --latest raises the range in package.json to the fixed version.`,
      {
        ...source,
        chains,
        command: inDirectory(lockfile, 'bun audit fix --latest'),
        target: blocked.to,
      },
    )
  }
  const overridable = packages.filter((blocker) => !blocker.bundled && blocker.override === null)
  const bundled = packages.filter((blocker) => blocker.bundled)
  const notes = [
    bundled.length > 0
      ? `${bundled.map((blocker) => blocker.dependent).join(', ')} bundles it, so only a new release of that package can change it.`
      : '',
    manifests.length > 0
      ? `${manifests.map((blocker) => blocker.dependent).join(', ')} needs its range raised as well.`
      : '',
  ].filter((note) => note !== '')
  if (overridable.length === 0) {
    return step('blocked', lockfile, [base, ...notes].join(' '), {
      ...source,
      chains,
      target: blocked.to,
    })
  }
  const overrides = Object.fromEntries(
    overridable.map((blocker) => [nameOf(blocker.dependent), { [finding.name]: blocked.to }]),
  )
  const manifest = posix.join(posix.dirname(lockfile), 'package.json')
  return step(
    'blocked',
    lockfile,
    [
      base,
      `Adding these overrides to ${manifest} and running bun install forces ${blocked.to} on ${overridable.map((blocker) => blocker.dependent).join(', ')}, outside the range they declare; check that they work with it.`,
      ...notes,
    ].join(' '),
    {
      ...source,
      chains,
      snippet: JSON.stringify({ overrides }, null, 2),
      target: blocked.to,
    },
  )
}

const incompleteReasons = {
  manifestUnavailable: 'Bun could not fetch its registry manifest, so it could not plan a fix',
  unaudited: 'Bun could not audit it',
  unmatched: 'Bun could not match it in bun.lock',
  vulnerableAfterInstall: "Bun's fix would leave it vulnerable",
} as const

/** A bun.lock finding, from Bun's plan for that lockfile. */
function bunStep(
  lockfile: string,
  finding: RemediationFinding,
  context: RemediationContext,
): RemediationStep {
  const audit = context.audits.get(lockfile)
  if (audit === undefined) {
    return step(
      'unknown',
      lockfile,
      `Bun's plan for ${lockfile} isn't available yet; bomscan runs bun audit fix --dry-run at each refresh.`,
    )
  }
  if (audit.status === 'failed') {
    return step('unknown', lockfile, `Bun's plan for ${lockfile} is unknown: ${audit.error}`)
  }
  const source = { plannedAt: audit.ranAt, source: `bun audit fix ${audit.bun}` }
  const { plan } = audit
  const { name, version } = finding
  if (plan.unattributed.length > 0) {
    return step(
      'unknown',
      lockfile,
      `Bun's plan is incomplete in a way bomscan can't attribute to a package: ${plan.unattributed.join('; ')}`,
      source,
    )
  }
  const incomplete = plan.incomplete.find(
    (entry) => entry.names.includes(name) && (entry.version === null || entry.version === version),
  )
  if (incomplete !== undefined) {
    const detail = incomplete.reason === '' ? '' : ` (${incomplete.reason})`
    return step('unknown', lockfile, `${incompleteReasons[incomplete.kind]}${detail}.`, source)
  }
  const known = audit.advisories.get(name) ?? new Set<string>()
  if (![finding.advisory, ...finding.ids].some((id) => known.has(id))) {
    const fix = firstFix(finding)
    const hint = fix.state === 'available' ? fix.version : null
    return step(
      'unknown',
      lockfile,
      `npm's advisory data, which bun audit reads, doesn't list ${finding.advisory} for ${name}, so Bun's plan doesn't cover it.${hint === null ? '' : ` OSV lists ${hint} as fixed; whether it fits the dependents' ranges isn't checked.`}`,
      source,
    )
  }
  const unfixable = plan.unfixable.find((entry) => entry.name === name && entry.from === version)
  if (unfixable !== undefined) {
    return step(
      'no-fix',
      lockfile,
      `No published version of ${name} fixes ${unfixable.advisories.join(', ') || finding.advisory}, according to npm's advisory data.`,
      source,
    )
  }
  const fix = plan.fixes.find((entry) => entry.name === name && entry.from === version)
  if (fix !== undefined) {
    const notes = [
      fix.manifests.length > 0 ? ` It also bumps the exact pin ${fix.manifests.join(', ')}.` : '',
      fix.newerThanMinimumReleaseAge
        ? " The fixed version is newer than bunfig.toml's minimumReleaseAge; Bun applies it anyway."
        : '',
    ].join('')
    return step(
      'fixable',
      lockfile,
      `bun audit fix moves ${name} from ${version} to ${fix.to}, inside every dependent's range.${notes}`,
      { ...source, command: inDirectory(lockfile, 'bun audit fix'), target: fix.to },
    )
  }
  const blocked = plan.blocked.find((entry) => entry.name === name && entry.from === version)
  if (blocked !== undefined) {
    return blockedStep(lockfile, finding, blocked, context.bunLocks.get(lockfile), source)
  }
  return step(
    'unknown',
    lockfile,
    `Bun's plan names no change for ${name} ${version}; npm's advisory data may not count this version as affected.`,
    source,
  )
}

function securityState(branch: SecurityBranch): LockState {
  if (branch.packages === null) {
    return { problem: branch.problem ?? 'Its bun.lock could not be read.', status: 'unknown' }
  }
  return lockState(
    branch.packages.map(([ecosystem, name, version]) => ({ ecosystem, name, version })),
  )
}

/** The `security-fixes/bun` branch, when it already drops the version from this bun.lock. */
function securityFix(
  lockfile: string,
  finding: RemediationFinding,
  context: RemediationContext,
  underlying: RemediationStep,
): RemediationStep | null {
  const branch = context.securityBranches.get(lockfile)
  const current = context.lockfiles.branch.get(lockfile)
  if (branch?.commit === null || branch === undefined || current === undefined) {
    return null
  }
  const fix = branchFix(
    {
      branch: new Map([[lockfile, securityState(branch)]]),
      build: { commit: branch.commit, problem: null },
      built: new Map([[lockfile, current]]),
    },
    finding,
  )
  if (fix.state !== 'fixed') {
    return null
  }
  const now =
    fix.versions.length > 0
      ? ` and installs ${fix.versions.join(', ')}`
      : ` and installs no version of ${finding.name}`
  const link: RemediationBranch = {
    commit: branch.commit,
    label: SECURITY_BRANCH,
    url: `https://github.com/${context.repository}/tree/${SECURITY_BRANCH}`,
  }
  return {
    ...underlying,
    branch: link,
    state: 'security-branch',
    summary: `${SECURITY_BRANCH} at ${branch.commit.slice(0, SHORT_SHA)} already drops ${finding.name} ${finding.version}${now}. Merging its pull request applies the fix. ${underlying.summary}`,
  }
}

/** Whether the repository runs the shared workflow for this bun.lock, and what its branch holds. */
function workflowNote(lockfile: string, context: RemediationContext): string {
  if (context.securityPaths.length === 0) {
    return "This repository doesn't call the shared bun-security-fixes workflow, so no security-fixes/bun branch is kept for it."
  }
  if (!context.securityPaths.includes(lockfile)) {
    return `The shared bun-security-fixes workflow covers ${context.securityPaths.join(', ')}, not ${lockfile}.`
  }
  const branch = context.securityBranches.get(lockfile)
  if (branch === undefined) {
    return `The repository calls the shared bun-security-fixes workflow; its ${SECURITY_BRANCH} branch is read at the next refresh.`
  }
  if (branch.commit === null) {
    return branch.problem === null
      ? `The repository calls the shared bun-security-fixes workflow, and no ${SECURITY_BRANCH} branch exists now.`
      : `The repository calls the shared bun-security-fixes workflow; its ${SECURITY_BRANCH} branch could not be read: ${branch.problem}`
  }
  return branch.problem === null
    ? `The repository calls the shared bun-security-fixes workflow; ${SECURITY_BRANCH} is at ${branch.commit.slice(0, SHORT_SHA)}.`
    : `The repository calls the shared bun-security-fixes workflow; ${SECURITY_BRANCH} at ${branch.commit.slice(0, SHORT_SHA)} could not be read: ${branch.problem}`
}

/** Whether some lockfile of the scanned build installs the package. */
function builtInstalls(lockfiles: BranchLockfiles, identity: PackageIdentity): boolean {
  const key = `${identity.ecosystem} ${identity.name} ${identity.version}`
  return [...lockfiles.built.values()].some(
    (state) => state.status === 'available' && state.packages.has(key),
  )
}

function placeKey(identity: PackageIdentity): string {
  return `${packageKey(identity)}\u0000${normalizedVersion(identity.ecosystem, identity.version)}`
}

/** Where the SBOMs of the images that ship the finding found it. */
function imagePlacesOf(
  finding: RemediationFinding,
  context: RemediationContext,
): readonly ImagePlace[] {
  const services = new Set(
    finding.locations.filter((place) => place.kind === 'image').map((place) => place.path),
  )
  return (context.imagePlaces.get(placeKey(finding)) ?? []).filter((place) =>
    services.has(place.service),
  )
}

/** A package a binary or another package in the image bundles: only its new release helps. */
function bundledStep(
  finding: RemediationFinding,
  target: string,
  places: readonly ImagePlace[],
): RemediationStep {
  const paths = [...new Set(places.flatMap((place) => place.paths))].toSorted(text.compare)
  const more = paths.length > SHOWN_PATHS ? `, and ${paths.length - SHOWN_PATHS} more` : ''
  const where =
    paths.length === 0
      ? "The SBOM records no path for it, so bomscan can't name the binary or package that bundles it."
      : `The SBOM finds it in ${paths.slice(0, SHOWN_PATHS).join(', ')}${more}.`
  const toolchain =
    finding.ecosystem === 'Go' && (finding.name === 'stdlib' || finding.name === 'toolchain')
  const action = toolchain
    ? `Go ${target} fixes it; the binary that bundles it needs a release built with Go ${target} or newer.`
    : `${finding.name} ${target} fixes it; the component that bundles it needs a release that ships ${target} or newer.`
  return step(
    'bundled',
    null,
    `The image brings it inside a binary or package it bundles, not from its OS package database. ${action} ${where}`,
    { target },
  )
}

/** A finding no lockfile of the default branch has: in an image only. */
function imageStep(finding: RemediationFinding, context: RemediationContext): RemediationStep {
  const { branch } = finding
  const branchName = context.position?.branch ?? 'the default branch'
  if (branch?.state === 'fixed') {
    const newer = context.position?.newer ?? null
    const build: RemediationBranch | null =
      newer === null || newer === 'none'
        ? null
        : { commit: newer.sha, label: `build ${newer.sha.slice(0, SHORT_SHA)}`, url: newer.runUrl }
    let next = `Whether a newer build of ${branchName} exists is unknown; the next one ships without it.`
    if (newer === 'none') {
      next = `No newer build of ${branchName} exists yet; the next one ships without it.`
    } else if (newer !== null) {
      next = `Build ${newer.sha.slice(0, SHORT_SHA)} is newer and not scanned yet; scanning it shows whether its images still carry it.`
    }
    return step(
      'fixed-on-branch',
      null,
      `${branchName} dropped ${finding.name} ${finding.version} from ${branch.paths.join(', ')} after the scanned build. ${next}`,
      { branch: build },
    )
  }
  const fromImage =
    !lockfileEcosystems.has(finding.ecosystem) ||
    (context.lockfiles.build?.problem === null &&
      [...context.lockfiles.built.values()].every((state) => state.status !== 'unknown') &&
      !builtInstalls(context.lockfiles, finding))
  if (!fromImage) {
    return step(
      'unknown',
      null,
      `bomscan can't tell whether a lockfile or the image brings it: ${branch?.reason ?? 'the scanned build is unknown'}`,
    )
  }
  const fix = firstFix(finding)
  if (fix.state !== 'available') {
    return unfixedStep(finding, fix, null, 'The image brings it, not a lockfile. ')
  }
  const target = fix.version
  const places = imagePlacesOf(finding, context)
  const fromBase =
    isOsEcosystem(finding.ecosystem) ||
    (places.length > 0 && places.every((place) => baseOrigins.has(place.origin)))
  if (!fromBase) {
    return bundledStep(finding, target, places)
  }
  return step(
    'image',
    null,
    `The image brings it, not a lockfile. ${finding.name} ${target} fixes it. The image SBOM names no base image, so bomscan can't say which base image update ships it; rebuild once the image's base or package source has ${target}.`,
    { target },
  )
}

/** The remediation of one finding: a step per lockfile it is in, or the image's. */
function remediationOf(finding: RemediationFinding, context: RemediationContext): Remediation {
  const lockfiles = finding.locations
    .filter((place) => place.kind === 'lockfile')
    .map((place) => place.path)
  const bunLocks = lockfiles.filter((path) => posix.basename(path) === 'bun.lock')
  const steps =
    lockfiles.length === 0
      ? [imageStep(finding, context)]
      : lockfiles.map((path) => {
          if (posix.basename(path) !== 'bun.lock') {
            return osvStep(path, finding)
          }
          const planned = bunStep(path, finding, context)
          return planned.state === 'no-fix'
            ? planned
            : (securityFix(path, finding, context, planned) ?? planned)
        })
  const [primary] = steps.toSorted((left, right) => hardness[left.state] - hardness[right.state])
  const notes = [...new Set(bunLocks.map((path) => workflowNote(path, context)))]
  return {
    state: primary?.state ?? 'unknown',
    steps,
    workflow: notes.length === 0 ? null : notes.join(' '),
  }
}

function auditStateOf(stored: StoredAudit): AuditState {
  if (stored.plan === null || stored.advisories === null) {
    return { error: stored.error ?? 'Bun produced no plan.', status: 'failed' }
  }
  try {
    return {
      advisories: parseAdvisories(stored.advisories),
      bun: stored.bunVersion ?? 'of an unknown version',
      error: stored.error,
      plan: parsePlan(stored.plan),
      ranAt: stored.ranAt,
      status: 'planned',
    }
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error), status: 'failed' }
  }
}

/** Where each image's SBOM found each package version. */
async function storedImagePlaces(
  database: Database,
  repository: string,
): Promise<Map<string, ImagePlace[]>> {
  const { inventory } = await imageInventory(database, repository)
  const images = await Promise.all(
    (inventory?.images ?? []).map(async (image) => ({
      components: await storedComponents(database, repository, image.service),
      service: image.service,
    })),
  )
  const places = new Map<string, ImagePlace[]>()
  for (const { components, service } of images) {
    for (const component of components) {
      const identity = identityOf(component)
      if (identity === null) {
        continue
      }
      const key = placeKey(identity)
      const place = { origin: originOf(component, identity), paths: pathsOf(component), service }
      places.set(key, [...(places.get(key) ?? []), place])
    }
  }
  return places
}

/** Reads what a repository's remediations need from the database. */
async function remediationContext(
  database: Database,
  repository: string,
  lockfiles: BranchLockfiles,
  position: ScannedBuild | null,
): Promise<RemediationContext> {
  const snapshots = [...(await repositorySnapshots(database, repository)).values()].filter(
    (snapshot) => posix.basename(snapshot.path) === 'bun.lock' && snapshot.blobSha !== null,
  )
  const bunLocks = await Promise.all(
    snapshots.map(async (snapshot) => {
      const content = await blobText(database, snapshot.blobSha ?? '')
      return content === null ? [] : [[snapshot.path, content] as const]
    }),
  )
  const audits = await storedAudits(database, repository)
  return {
    audits: new Map(
      [...audits].flatMap(([path, audit]) => {
        const current = snapshots.find((snapshot) => snapshot.path === path)
        // A plan of older lockfile content describes another lockfile.
        return current?.blobSha === audit.blobSha ? [[path, auditStateOf(audit)] as const] : []
      }),
    ),
    bunLocks: new Map(bunLocks.flat()),
    imagePlaces: await storedImagePlaces(database, repository),
    lockfiles,
    position,
    repository,
    securityBranches: await storedSecurityBranches(database, repository),
    securityPaths: await calledFor(database, repository),
  }
}

export { remediationContext, remediationOf }
export type { RemediationContext, RemediationFinding }
