/*
 * Turns one engine invocation (`build`, `build-batch` or `check-namespaces`) into what the guest
 * runs: the engine's arguments with guest paths, the host directories it reads, and the outputs
 * the runner publishes on the host. Pure apart from reading a batch manifest.
 */
import { readFile } from 'node:fs/promises'
import { isAbsolute, posix, relative, resolve, sep } from 'node:path'

/** Where the guest finds things. */
const GUEST = {
  cache: '/scratch/cache',
  contexts: '/mnt/bomscan/context',
  engine: '/opt/bomscan/bomscan-engine',
  outputs: '/scratch/out',
  published: '/mnt/bomscan/out',
  run: '/mnt/bomscan/run',
  syft: '/opt/bomscan/syft',
} as const

/** A host directory the guest reads through a read-only mount. */
interface ContextMount {
  readonly host: string
  readonly guest: string
}

/**
 * One output: the engine writes `guest`, and the runner publishes it to `host` through a staging
 * directory beside it, mounted at `published`.
 */
interface Output {
  readonly host: string
  readonly guest: string
  /** The mount point of `staging` in the guest. */
  readonly published: string
  /** The batch target id, for a `build-batch` output. */
  readonly id?: string
}

/** An output with the staging directory the supervisor created for it. */
interface StagedOutput extends Output {
  readonly staging: string
}

interface Job {
  readonly command: 'build' | 'build-batch' | 'check-namespaces'
  readonly args: readonly string[]
  readonly contexts: readonly ContextMount[]
  readonly outputs: readonly Output[]
  /** The rewritten batch manifest, written to `${GUEST.run}/manifest.json`. */
  readonly manifest?: string
}

class UsageError extends Error {}

const BUILD_VALUE_FLAGS: ReadonlySet<string> = new Set([
  'build-arg',
  'cache',
  'cataloger',
  'dep-cache-crates-scope',
  'dep-cache-crates-upstream',
  'dep-cache-goproxy-scope',
  'dep-cache-goproxy-upstream',
  'file',
  'output',
  'platform',
  'stage-concurrency',
  'syft',
  'target',
])
const BATCH_VALUE_FLAGS: ReadonlySet<string> = new Set([
  'cache',
  'cataloger',
  'dep-cache-crates-scope',
  'dep-cache-crates-upstream',
  'dep-cache-goproxy-scope',
  'dep-cache-goproxy-upstream',
  'manifest',
  'platform',
  'stage-concurrency',
  'syft',
])
const BOOLEAN_FLAGS: ReadonlySet<string> = new Set(['verify'])
const DASHES = /^--?/u

type Flag = readonly [name: string, value: string | null]

/** A flag as the guest engine receives it; booleans keep the `=` form Go's flag package needs. */
function flagArgs([name, value]: Flag): string[] {
  if (value === null) {
    return [`--${name}`]
  }
  return BOOLEAN_FLAGS.has(name) ? [`--${name}=${value}`] : [`--${name}`, value]
}

/** Parses Go `flag` syntax (`-name value`, `--name=value`), stopping at the first positional. */
function parseFlags(
  args: readonly string[],
  valueFlags: ReadonlySet<string>,
): { readonly flags: readonly Flag[]; readonly positional: readonly string[] } {
  const flags: Flag[] = []
  let index = 0
  while (index < args.length) {
    const arg = args[index] ?? ''
    if (arg === '--') {
      index += 1
      break
    }
    if (!arg.startsWith('-') || arg === '-') {
      break
    }
    const body = arg.replace(DASHES, '')
    const equals = body.indexOf('=')
    const name = equals === -1 ? body : body.slice(0, equals)
    if (valueFlags.has(name)) {
      const value = equals === -1 ? args[index + 1] : body.slice(equals + 1)
      if (value === undefined) {
        throw new UsageError(`flag needs an argument: -${name}`)
      }
      flags.push([name, value])
      index += equals === -1 ? 2 : 1
    } else if (BOOLEAN_FLAGS.has(name)) {
      flags.push([name, equals === -1 ? null : body.slice(equals + 1)])
      index += 1
    } else {
      throw new UsageError(`the unkernel runner does not support -${name}`)
    }
  }
  return { flags, positional: args.slice(index) }
}

function inside(parent: string, child: string): boolean {
  const path = relative(parent, child)
  return path === '' || (path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path))
}

/**
 * Mounts each outermost context directory once; nested contexts resolve inside their parent's
 * mount, so their layout in the guest matches the host's.
 */
function mountContexts(directories: readonly string[]): {
  readonly mounts: readonly ContextMount[]
  readonly guestPath: (host: string) => string
} {
  const unique = [...new Set(directories.map((directory) => resolve(directory)))].toSorted(
    (a, b) => a.length - b.length,
  )
  const mounts: ContextMount[] = []
  for (const directory of unique) {
    if (!mounts.some((mount) => inside(mount.host, directory))) {
      mounts.push({ guest: `${GUEST.contexts}/${String(mounts.length)}`, host: directory })
    }
  }
  const guestPath = (host: string): string => {
    const absolute = resolve(host)
    const mount = mounts.find((candidate) => inside(candidate.host, absolute))
    if (mount === undefined) {
      throw new UsageError(`${host} is outside every build context`)
    }
    return posix.join(mount.guest, ...relative(mount.host, absolute).split(sep).filter(Boolean))
  }
  return { guestPath, mounts }
}

function output(host: string, index: number, id?: string): Output {
  return {
    guest: `${GUEST.outputs}/${String(index)}`,
    host: resolve(host),
    published: `${GUEST.published}/${String(index)}`,
    ...(id === undefined ? {} : { id }),
  }
}

/** A Dockerfile path: relative ones stay relative to the context, absolute ones must be inside it. */
function dockerfilePath(path: string, guestPath: (host: string) => string): string {
  return isAbsolute(path) ? guestPath(path) : path
}

/** Only the pinned guest tool can be used. An empty path disables even a previously placed copy. */
function guestSyft(flags: readonly Flag[], installed: boolean): string {
  return installed && flags.findLast(([name]) => name === 'syft')?.[1] !== '' ? GUEST.syft : ''
}

function buildJob(args: readonly string[], hasSyft: boolean): Job {
  const { flags, positional } = parseFlags(args, BUILD_VALUE_FLAGS)
  const [context] = positional
  if (positional.length !== 1 || context === undefined) {
    throw new UsageError('build needs exactly one CONTEXT')
  }
  const { guestPath, mounts } = mountContexts([context])
  const outputs: Output[] = []
  const guestArgs: string[] = ['build']
  for (const [name, value] of flags) {
    if (name === 'output' && value !== null) {
      const out = output(value, 0)
      outputs.push(out)
      guestArgs.push('--output', out.guest)
    } else if (name === 'file' && value !== null) {
      guestArgs.push('--file', dockerfilePath(value, guestPath))
    } else if (name !== 'cache' && name !== 'syft') {
      guestArgs.push(...flagArgs([name, value]))
    }
  }
  if (outputs.length !== 1) {
    throw new UsageError('build needs one --output')
  }
  guestArgs.push('--cache', GUEST.cache, '--syft', guestSyft(flags, hasSyft), guestPath(context))
  return { args: guestArgs, command: 'build', contexts: mounts, outputs }
}

function fields(value: unknown, message: string): ReadonlyMap<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new UsageError(message)
  }
  return new Map(Object.entries(value))
}

function text(value: unknown, message: string): string {
  if (typeof value !== 'string' || value === '') {
    throw new UsageError(message)
  }
  return value
}

async function batchJob(args: readonly string[], hasSyft: boolean): Promise<Job> {
  const { flags, positional } = parseFlags(args, BATCH_VALUE_FLAGS)
  if (positional.length > 0) {
    throw new UsageError('build-batch accepts no positional arguments')
  }
  const manifestPath = flags.find(([name]) => name === 'manifest')?.[1]
  if (manifestPath === undefined || manifestPath === null) {
    throw new UsageError('build-batch requires --manifest')
  }
  const parsed: unknown = JSON.parse(await readFile(manifestPath, 'utf8'))
  const manifest = fields(parsed, 'the batch manifest is not an object')
  const rawTargets = manifest.get('targets')
  if (!Array.isArray(rawTargets) || rawTargets.length === 0) {
    throw new UsageError('batch manifest requires at least one target')
  }
  const targets = rawTargets.map((target: unknown) =>
    fields(target, 'a batch target is not an object'),
  )
  const rawPrivate = manifest.get('privateContexts')
  const privates = Array.isArray(rawPrivate)
    ? rawPrivate.map((entry: unknown) => text(entry, 'a private context is not a path'))
    : []
  const { guestPath, mounts } = mountContexts([
    ...targets.map((target) => text(target.get('context'), 'a batch target needs a context')),
    ...privates,
  ])
  const outputs = targets.map((target, index) => {
    const id = text(target.get('id'), 'a batch target needs an id')
    return output(text(target.get('output'), `${id}: a batch target needs an output`), index, id)
  })
  const rewritten = targets.map((target, index) => {
    const file = target.get('dockerfile')
    return Object.fromEntries([
      ...target,
      ['context', guestPath(text(target.get('context'), 'a batch target needs a context'))],
      ['output', outputs[index]?.guest],
      ...(typeof file === 'string' && file !== ''
        ? [['dockerfile', dockerfilePath(file, guestPath)] as const]
        : []),
    ])
  })
  const guestArgs: string[] = ['build-batch', '--manifest', `${GUEST.run}/manifest.json`]
  for (const flag of flags) {
    if (flag[0] !== 'manifest' && flag[0] !== 'cache' && flag[0] !== 'syft') {
      guestArgs.push(...flagArgs(flag))
    }
  }
  guestArgs.push('--cache', GUEST.cache, '--syft', guestSyft(flags, hasSyft))
  const guestManifest = new Map([
    ...manifest,
    ['targets', rewritten],
    ...(Array.isArray(rawPrivate)
      ? [['privateContexts', privates.map((path) => guestPath(path))] as const]
      : []),
  ])
  return {
    args: guestArgs,
    command: 'build-batch',
    contexts: mounts,
    manifest: `${JSON.stringify(Object.fromEntries(guestManifest), null, 2)}\n`,
    outputs,
  }
}

/** The guest job for an engine invocation; throws UsageError for what the runner can't run. */
async function engineJob(args: readonly string[], hasSyft = false): Promise<Job> {
  const [command, ...rest] = args
  if (command === 'build') {
    return buildJob(rest, hasSyft)
  }
  if (command === 'build-batch') {
    return await batchJob(rest, hasSyft)
  }
  if (command === 'check-namespaces' && rest.length === 0) {
    return { args: ['check-namespaces'], command, contexts: [], outputs: [] }
  }
  throw new UsageError(
    'the unkernel runner runs build, build-batch, check-namespaces, version and runtime',
  )
}

export { engineJob, GUEST, UsageError }
export type { Job, StagedOutput }
