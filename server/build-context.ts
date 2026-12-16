/*
 * The build context of a computed SBOM: a Git checkout of one commit with the tags that point at
 * it, the refs a CI job that builds that commit would see. VCS stamping reads them, such as the
 * main module version Go writes into a binary. Only that commit is fetched, without history.
 *
 * When a persistent cache directory is provided, a private bare cache scoped to the repository
 * and remote retains a private ref (`refs/bomscan/cache`) for Git fetch negotiation across
 * successive commits. Remote fetches and tag discovery still contact the remote with the caller's
 * credentials on every checkout so access checks stay intact, while the temporary build checkout
 * contains only the requested shallow commit and its current tags.
 *
 * The connection's token reaches Git through its environment as an HTTP header for the remote's
 * origin, so it never appears in a command line, in any repository's configuration or in a log.
 * The user's and system Git configuration are ignored, so no credential helper stores it and no
 * URL rewrite sends it elsewhere.
 *
 * Git runs in its own process group, so stopping it also stops its transport helpers, such as
 * `git-remote-http`, which otherwise keep running while blocked on the network.
 */
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { access, chmod, mkdir, mkdtemp, open, rename, rm } from 'node:fs/promises'
import { dirname, join } from 'node:path'

const SHA = /^[0-9a-f]{40}$/u
const TAG_REF = /^(?<sha>[0-9a-f]{40})\trefs\/tags\/(?<tag>[^\s^]+)(?<peeled>\^\{\})?$/u
// Git's output kept for an error message; enough for its last lines.
const KEPT_OUTPUT = 4096
const MINUTE = 60_000
// How long Git and its helpers get after SIGTERM before the group gets SIGKILL.
const TERMINATION_GRACE = 5000
// A transfer averaging under 1 byte/s for a minute is stalled; keepalives keep a slow server above.
const LOW_SPEED_LIMIT = '1'
const LOW_SPEED_SECONDS = '60'
const CACHE_REF = 'refs/bomscan/cache'
const TEMP_TAG_PREFIX = 'refs/bomscan/tags/'
const LOCK_RELEASE_GRACE_MS = 500
const CLEANUP_TIMEOUT_MS = 5000

const cacheQueues = new Map<string, Promise<void>>()

interface BuildSource {
  /** The remote, such as `https://github.com/owner/name.git`. */
  readonly url: string
  readonly commit: string
  /** The token that reads the remote over HTTPS, or null for a public or local one. */
  readonly token: string | null
  /** How long the whole checkout may take, in milliseconds, before Git is stopped. */
  readonly timeout: number
  /** Stops the checkout, terminating a running Git. */
  readonly signal?: AbortSignal
  /** Persistent cache root (such as the engine cache) for private bare Git object reuse. */
  readonly cacheDirectory?: string
  /** Repository identifier used to scope the persistent Git cache alongside the remote URL. */
  readonly repository?: string
}

interface CheckedOut {
  readonly commit: string
  /** The tags that point at the commit, fetched with it. */
  readonly tags: readonly string[]
}

function baseGitEnvironment(settings: readonly [string, string][]): Record<string, string> {
  const environment: Record<string, string> = {}
  for (const [name, value] of Object.entries(process.env)) {
    if (typeof value === 'string' && !name.startsWith('GIT_')) {
      environment[name] = value
    }
  }
  Object.assign(environment, {
    GIT_CONFIG_COUNT: String(settings.length),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0',
    ...Object.fromEntries(
      settings.flatMap(([key, value], index) => [
        [`GIT_CONFIG_KEY_${index}`, key],
        [`GIT_CONFIG_VALUE_${index}`, value],
      ]),
    ),
  })
  return environment
}

/** Git's environment for remote access: no ambient config, no prompts, token for origin only. */
function gitEnvironment(source: BuildSource): Record<string, string> {
  const settings: [string, string][] = [
    ['credential.helper', ''],
    ['http.lowSpeedLimit', LOW_SPEED_LIMIT],
    ['http.lowSpeedTime', LOW_SPEED_SECONDS],
  ]
  const remote = new URL(source.url)
  if (source.token !== null && remote.protocol === 'https:') {
    const { origin } = remote
    const basic = Buffer.from(`x-access-token:${source.token}`, 'utf8').toString('base64')
    settings.push([`http.${origin}/.extraheader`, `AUTHORIZATION: basic ${basic}`])
  }
  return baseGitEnvironment(settings)
}

/** Git's environment for local bare-cache and checkout operations: no credentials or ambient config. */
function localGitEnvironment(): Record<string, string> {
  return baseGitEnvironment([['credential.helper', '']])
}

/** Signals Git's process group, which may already be gone. */
function signalGroup(pid: number, signal: NodeJS.Signals): void {
  try {
    process.kill(-pid, signal)
  } catch {
    // ESRCH: every process of the group has exited.
  }
}

/**
 * Runs Git in `directory` and answers its standard output; a failure carries its last output. When
 * `stop` aborts, Git's process group gets SIGTERM, then SIGKILL after a grace period, and the
 * failure names the abort's reason. It settles only once Git and its helpers closed their output.
 */
async function git(
  directory: string,
  args: readonly string[],
  environment: Record<string, string>,
  stop: AbortSignal,
  lockFd?: number,
): Promise<string> {
  const stopped = (): Error =>
    new Error(`git ${args[0] ?? ''} was stopped: ${String(stop.reason)}.`)
  if (stop.aborted) {
    throw stopped()
  }
  return await new Promise<string>((resolve, reject) => {
    const child = spawn('git', args, {
      cwd: directory,
      detached: true,
      env: environment,
      stdio: lockFd === undefined ? ['ignore', 'pipe', 'pipe'] : ['ignore', 'pipe', 'pipe', lockFd],
    })
    let escalation: ReturnType<typeof setTimeout> | undefined
    const abort = (): void => {
      const { pid } = child
      if (pid !== undefined) {
        signalGroup(pid, 'SIGTERM')
        escalation = setTimeout(() => {
          signalGroup(pid, 'SIGKILL')
        }, TERMINATION_GRACE)
      }
    }
    stop.addEventListener('abort', abort, { once: true })
    const output: Buffer[] = []
    let errors = ''
    child.stdout?.on('data', (chunk: Buffer) => {
      output.push(chunk)
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      errors = (errors + chunk.toString('utf8')).slice(-KEPT_OUTPUT)
    })
    child.once('error', (error) => {
      if (child.pid === undefined) {
        stop.removeEventListener('abort', abort)
        reject(error)
      }
    })
    child.once('close', (code) => {
      clearTimeout(escalation)
      stop.removeEventListener('abort', abort)
      if (stop.aborted) {
        reject(stopped())
      } else if (code === 0) {
        resolve(Buffer.concat(output).toString('utf8'))
      } else {
        const detail = errors.trim().split('\n').at(-1) ?? ''
        reject(new Error(`git ${args[0] ?? ''} failed${detail === '' ? '' : `: ${detail}`}`))
      }
    })
  })
}

/** The tags `ls-remote` lists for `commit`: annotated ones by their peeled commit. */
function tagsAt(listing: string, commit: string): string[] {
  const direct = new Map<string, string>()
  const peeled = new Map<string, string>()
  for (const line of listing.split('\n')) {
    const groups = TAG_REF.exec(line)?.groups
    const tag = groups?.['tag']
    const sha = groups?.['sha']
    if (tag !== undefined && sha !== undefined) {
      ;(groups?.['peeled'] === undefined ? direct : peeled).set(tag, sha)
    }
  }
  return [...direct.keys()]
    .filter((tag) => (peeled.get(tag) ?? direct.get(tag)) === commit)
    .toSorted()
}

function bareCachePath(cacheDirectory: string, url: string, repository?: string): string {
  const scope = `${(repository ?? '').toLowerCase()}\0${url}`
  const hash = createHash('sha256').update(scope).digest('hex')
  return join(cacheDirectory, 'git', `${hash}.git`)
}

function toError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error))
}

function createDeferred(): { readonly promise: Promise<void>; readonly resolve: () => void } {
  const handle: { resolve?: () => void } = {}
  const promise = new Promise<void>((resolve) => {
    handle.resolve = resolve
  })
  return {
    promise,
    resolve: () => {
      handle.resolve?.()
    },
  }
}

async function ignoreError(work: Promise<unknown>): Promise<void> {
  try {
    await work
  } catch {
    // Cleanup error ignored so the primary error is preserved.
  }
}

/**
 * Acquires a kernel-enforced exclusive flock(2) on an open file description owned by this process
 * and passes its fd to `work` so detached Git writers inherit the same open file description.
 * If this process crashes while a Git writer is still running, the kernel holds the lock until
 * the last writer exits and closes the inherited descriptor; once all holders exit, the lock is
 * released automatically without stale lockfiles or unlink races.
 */
async function withProcessLock<T>(
  lockFile: string,
  stop: AbortSignal,
  work: (lockFd: number) => Promise<T>,
): Promise<T> {
  if (stop.aborted) {
    throw new Error(`git cache lock was stopped: ${String(stop.reason)}.`)
  }
  await mkdir(dirname(lockFile), { mode: 0o700, recursive: true })
  const handle = await open(lockFile, 'a', 0o600)
  try {
    await chmod(lockFile, 0o600)
    const child = spawn('flock', ['--exclusive', '3'], {
      detached: true,
      stdio: ['ignore', 'ignore', 'pipe', handle.fd],
    })
    const closed = new Promise<number | null>((resolve) => {
      child.once('close', (code) => {
        resolve(code)
      })
      child.once('error', () => {
        resolve(null)
      })
    })
    const killGroup = (signal: NodeJS.Signals): void => {
      if (child.pid === undefined) {
        return
      }
      try {
        process.kill(-child.pid, signal)
      } catch {
        // Waiter process group already exited.
      }
    }
    await new Promise<void>((resolve, reject) => {
      let stderr = ''
      let settled = false
      const state: { escalate?: ReturnType<typeof setTimeout>; cleanup?: () => void } = {}
      const finishAbort = async (): Promise<void> => {
        await closed
        state.cleanup?.()
        reject(new Error(`git cache lock was stopped: ${String(stop.reason)}.`))
      }
      const onAbort = (): void => {
        if (settled) {
          return
        }
        settled = true
        killGroup('SIGTERM')
        state.escalate = setTimeout(() => {
          killGroup('SIGKILL')
        }, LOCK_RELEASE_GRACE_MS)
        void finishAbort()
      }
      const onErrorData = (chunk: Buffer): void => {
        stderr = (stderr + chunk.toString('utf8')).slice(-KEPT_OUTPUT)
      }
      const onSpawnError = (error: Error): void => {
        if (settled) {
          return
        }
        settled = true
        state.cleanup?.()
        reject(error)
      }
      const onClose = (code: number | null): void => {
        if (settled) {
          return
        }
        settled = true
        state.cleanup?.()
        if (code === 0) {
          resolve()
          return
        }
        const detail = stderr.trim()
        reject(
          new Error(
            `git cache lock failed (exit ${String(code)})${detail === '' ? '' : `: ${detail}`}`,
          ),
        )
      }
      state.cleanup = (): void => {
        clearTimeout(state.escalate)
        stop.removeEventListener('abort', onAbort)
        child.stderr?.off('data', onErrorData)
        child.off('error', onSpawnError)
        child.off('close', onClose)
      }
      stop.addEventListener('abort', onAbort, { once: true })
      child.stderr?.on('data', onErrorData)
      child.once('error', onSpawnError)
      child.once('close', onClose)
      if (stop.aborted) {
        onAbort()
      }
    })
    return await work(handle.fd)
  } finally {
    await ignoreError(handle.close())
  }
}

async function waitForPrevious(previous: Promise<void>, stop: AbortSignal): Promise<void> {
  if (stop.aborted) {
    throw new Error(`git cache lock was stopped: ${String(stop.reason)}.`)
  }
  await new Promise<void>((resolve, reject) => {
    const onAbort = (): void => {
      reject(new Error(`git cache lock was stopped: ${String(stop.reason)}.`))
    }
    stop.addEventListener('abort', onAbort, { once: true })
    const finish = async (): Promise<void> => {
      await previous
      stop.removeEventListener('abort', onAbort)
      resolve()
    }
    void finish()
  })
}

/** Serializes updates to one bare cache path across concurrent callers and processes. */
async function withCacheLock<T>(
  barePath: string,
  stop: AbortSignal,
  work: (lockFd: number) => Promise<T>,
): Promise<T> {
  const previous = cacheQueues.get(barePath) ?? Promise.resolve()
  const { promise: current, resolve: releaseQueue } = createDeferred()
  const tail = (async (): Promise<void> => {
    await previous
    await current
  })()
  cacheQueues.set(barePath, tail)
  try {
    await waitForPrevious(previous, stop)
    return await withProcessLock(`${barePath}.lock`, stop, work)
  } finally {
    releaseQueue()
    if (cacheQueues.get(barePath) === tail) {
      cacheQueues.delete(barePath)
    }
  }
}

async function ensureBareCache(
  barePath: string,
  localEnv: Record<string, string>,
  stop: AbortSignal,
  lockFd: number,
): Promise<void> {
  const parent = dirname(barePath)
  await mkdir(parent, { mode: 0o700, recursive: true })
  try {
    await access(join(barePath, 'HEAD'))
    return
  } catch {
    // Initialize a new private bare cache atomically beside the target path.
  }
  const temporary = await mkdtemp(join(parent, '.git-cache-'))
  try {
    await chmod(temporary, 0o700)
    await git(temporary, ['init', '--bare', '--quiet'], localEnv, stop, lockFd)
    await rename(temporary, barePath)
  } catch (error) {
    await ignoreError(rm(temporary, { force: true, recursive: true }))
    try {
      await access(join(barePath, 'HEAD'))
    } catch {
      throw error
    }
  }
}

async function clearTemporaryTags(
  barePath: string,
  localEnv: Record<string, string>,
  lockFd: number,
): Promise<void> {
  const cleanup = new AbortController()
  const timer = setTimeout(() => {
    cleanup.abort('cleanup timeout')
  }, CLEANUP_TIMEOUT_MS)
  try {
    const listing = await git(
      barePath,
      ['for-each-ref', '--format=%(refname)', TEMP_TAG_PREFIX.slice(0, -1)],
      localEnv,
      cleanup.signal,
      lockFd,
    )
    const refs = listing
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.startsWith(TEMP_TAG_PREFIX))
    await refs.reduce<Promise<void>>(async (done, ref) => {
      await done
      await git(barePath, ['update-ref', '-d', ref], localEnv, cleanup.signal, lockFd)
    }, Promise.resolve())
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Fetches `source.commit` and lists remote tags concurrently under the shared deadline and
 * cancellation signal. If either fails, the sibling is stopped and awaited before returning.
 */
async function fetchCommitAndTags(
  fetchDirectory: string,
  tagsDirectory: string,
  source: BuildSource,
  fetchRefspec: string,
  environment: Record<string, string>,
  stop: AbortSignal,
  lockFd?: number,
): Promise<string[]> {
  const pairStop = new AbortController()
  const forwardAbort = (): void => {
    pairStop.abort(stop.reason)
  }
  if (stop.aborted) {
    pairStop.abort(stop.reason)
  } else {
    stop.addEventListener('abort', forwardAbort, { once: true })
  }
  const failure: { error: Error | null } = { error: null }
  const runPeer = async (work: () => Promise<string>): Promise<string> => {
    try {
      return await work()
    } catch (error) {
      if (failure.error === null) {
        failure.error = toError(error)
        pairStop.abort('peer git command failed')
      }
      throw error
    }
  }
  try {
    const fetchPromise = runPeer(
      async () =>
        await git(
          fetchDirectory,
          [
            'fetch',
            '--quiet',
            '--no-write-fetch-head',
            '--depth=1',
            '--no-tags',
            source.url,
            fetchRefspec,
          ],
          environment,
          pairStop.signal,
          lockFd,
        ),
    )
    const tagsPromise = runPeer(
      async () =>
        await git(tagsDirectory, ['ls-remote', '--tags', source.url], environment, pairStop.signal),
    )
    const [fetchOutcome, tagsOutcome] = await Promise.allSettled([fetchPromise, tagsPromise])
    if (stop.aborted) {
      throw new Error(`git fetch was stopped: ${String(stop.reason)}.`)
    }
    if (failure.error !== null) {
      throw failure.error
    }
    if (fetchOutcome.status === 'rejected') {
      throw toError(fetchOutcome.reason)
    }
    if (tagsOutcome.status === 'rejected') {
      throw toError(tagsOutcome.reason)
    }
    return tagsAt(tagsOutcome.value, source.commit)
  } finally {
    stop.removeEventListener('abort', forwardAbort)
  }
}

/**
 * Checks out `source.commit` and the tags pointing at it into `directory`, which must not exist.
 * On `source.signal` or after `source.timeout`, Git is stopped; on any failure `directory` is
 * removed once Git exited.
 */
async function checkoutCommit(source: BuildSource, directory: string): Promise<CheckedOut> {
  if (!SHA.test(source.commit)) {
    throw new Error(`${source.commit} is not a full commit SHA.`)
  }
  source.signal?.throwIfAborted()
  const environment = gitEnvironment(source)
  const localEnvironment = localGitEnvironment()
  const stop = new AbortController()
  const cancel = (): void => {
    stop.abort('the refresh was cancelled')
  }
  source.signal?.addEventListener('abort', cancel, { once: true })
  const timer = setTimeout(() => {
    stop.abort(`the checkout exceeded its ${String(source.timeout / MINUTE)}-minute limit`)
  }, source.timeout)
  await mkdir(directory)
  try {
    if (source.cacheDirectory === undefined) {
      return await fetchDirect(source, directory, environment, localEnvironment, stop.signal)
    }
    return await fetchWithBareCache(
      source,
      source.cacheDirectory,
      directory,
      environment,
      localEnvironment,
      stop.signal,
    )
  } catch (error) {
    await rm(directory, { force: true, recursive: true })
    throw error
  } finally {
    clearTimeout(timer)
    source.signal?.removeEventListener('abort', cancel)
  }
}

/** Keeps only tags whose fetched object peels to `commit` (guards against tags moved mid-fetch). */
async function tagsMatchingCommit(
  repoDir: string,
  tags: readonly string[],
  refOf: (tag: string) => string,
  commit: string,
  localEnvironment: Record<string, string>,
  stop: AbortSignal,
  lockFd?: number,
): Promise<string[]> {
  return await tags.reduce<Promise<string[]>>(async (matchedPromise, tag) => {
    const matched = await matchedPromise
    try {
      const peeled = (
        await git(
          repoDir,
          ['rev-parse', '--verify', `${refOf(tag)}^{commit}`],
          localEnvironment,
          stop,
          lockFd,
        )
      ).trim()
      return peeled === commit ? [...matched, tag] : matched
    } catch {
      return matched
    }
  }, Promise.resolve([]))
}

async function fetchDirect(
  source: BuildSource,
  directory: string,
  environment: Record<string, string>,
  localEnvironment: Record<string, string>,
  stop: AbortSignal,
): Promise<CheckedOut> {
  await git(directory, ['init', '--quiet'], localEnvironment, stop)
  const foundTags = await fetchCommitAndTags(
    directory,
    directory,
    source,
    source.commit,
    environment,
    stop,
  )
  let verifiedTags: string[] = []
  if (foundTags.length > 0) {
    await git(
      directory,
      [
        'fetch',
        '--quiet',
        '--no-write-fetch-head',
        '--depth=1',
        '--no-tags',
        source.url,
        ...foundTags.map((tag) => `+refs/tags/${tag}:refs/tags/${tag}`),
      ],
      environment,
      stop,
    )
    verifiedTags = await tagsMatchingCommit(
      directory,
      foundTags,
      (tag) => `refs/tags/${tag}`,
      source.commit,
      localEnvironment,
      stop,
    )
    const staleTags = foundTags.filter((tag) => !verifiedTags.includes(tag))
    await staleTags.reduce<Promise<void>>(async (done, tag) => {
      await done
      await git(directory, ['update-ref', '-d', `refs/tags/${tag}`], localEnvironment, stop)
    }, Promise.resolve())
  }
  return await detachCheckout(directory, source.commit, verifiedTags, localEnvironment, stop)
}

async function fetchWithBareCache(
  source: BuildSource,
  cacheDirectory: string,
  directory: string,
  environment: Record<string, string>,
  localEnvironment: Record<string, string>,
  stop: AbortSignal,
): Promise<CheckedOut> {
  const barePath = bareCachePath(cacheDirectory, source.url, source.repository)
  const tags = await withCacheLock(barePath, stop, async (lockFd) => {
    await ensureBareCache(barePath, localEnvironment, stop, lockFd)
    await clearTemporaryTags(barePath, localEnvironment, lockFd)
    const foundTags = await fetchCommitAndTags(
      barePath,
      directory,
      source,
      `+${source.commit}:${CACHE_REF}`,
      environment,
      stop,
      lockFd,
    )
    try {
      let verifiedTags: string[] = []
      if (foundTags.length > 0) {
        await git(
          barePath,
          [
            'fetch',
            '--quiet',
            '--no-write-fetch-head',
            '--depth=1',
            '--no-tags',
            source.url,
            ...foundTags.map((tag) => `+refs/tags/${tag}:${TEMP_TAG_PREFIX}${tag}`),
          ],
          environment,
          stop,
          lockFd,
        )
        verifiedTags = await tagsMatchingCommit(
          barePath,
          foundTags,
          (tag) => `${TEMP_TAG_PREFIX}${tag}`,
          source.commit,
          localEnvironment,
          stop,
          lockFd,
        )
      }
      await git(directory, ['init', '--quiet'], localEnvironment, stop)
      await git(
        directory,
        [
          'fetch',
          '--quiet',
          '--no-write-fetch-head',
          '--depth=1',
          '--no-tags',
          barePath,
          source.commit,
          ...verifiedTags.map((tag) => `+${TEMP_TAG_PREFIX}${tag}:refs/tags/${tag}`),
        ],
        localEnvironment,
        stop,
        lockFd,
      )
      return verifiedTags
    } finally {
      await ignoreError(clearTemporaryTags(barePath, localEnvironment, lockFd))
    }
  })
  return await detachCheckout(directory, source.commit, tags, localEnvironment, stop)
}

async function detachCheckout(
  directory: string,
  commit: string,
  tags: readonly string[],
  localEnvironment: Record<string, string>,
  stop: AbortSignal,
): Promise<CheckedOut> {
  await git(
    directory,
    ['-c', 'advice.detachedHead=false', 'checkout', '--quiet', '--detach', commit],
    localEnvironment,
    stop,
  )
  const head = (await git(directory, ['rev-parse', 'HEAD'], localEnvironment, stop)).trim()
  if (head !== commit) {
    throw new Error(`Checked out ${head} instead of ${commit}.`)
  }
  return { commit: head, tags }
}

export { bareCachePath, checkoutCommit, tagsAt }
export type { BuildSource, CheckedOut }
