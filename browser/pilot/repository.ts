import type { BuildRequest } from '../../shared/findings-model.ts'
import { array, boolean, fields, number, string } from '../../shared/json.ts'
import { publicRepositoryNames } from '../../shared/settings-model.ts'
import { dependencyInput, needsInput } from './dependency-input.ts'
import type { DependencyInput } from './dependency-input.ts'
import { download } from './inputs.ts'
import { defaultEntries, WORKSPACE } from './javascript-entries.ts'
import { declaredRootEntry, nextRoutes } from './javascript.ts'
import type { BuildLog } from './messages.ts'
import { pnpmPath } from './pnpm-lock.ts'
import { workspacePlan } from './pnpm-workspace.ts'
import type { WorkspacePlan } from './pnpm-workspace.ts'

const HASH = /^[\da-f]{40}$/u
const SLASH = /^\.\/|\/$/gu
const BAD_PATH = /(?:^|\/)\.{0,2}(?:\/|$)|[\\\p{Cc}]/u
const MIB = 1024 * 1024
const METADATA_MIB = 16

function hash(value: unknown): string {
  const id = string(value)
  if (!HASH.test(id)) {
    throw new Error('GitHub returned an invalid object ID.')
  }
  return id
}

function pathOf(path: string): string {
  if (BAD_PATH.test(path)) {
    throw new Error(`Invalid repository path "${path}".`)
  }
  return path
}

async function githubJSON(url: string, immutable: boolean): Promise<unknown> {
  const response = await fetch(url, {
    credentials: 'omit',
    cache: immutable ? 'force-cache' : 'no-cache',
  })
  if (!response.ok) {
    const limit = response.status === 429 || response.headers.get('x-ratelimit-remaining') === '0'
    throw new Error(
      limit
        ? 'GitHub’s public API rate limit is exhausted. Try again after it resets.'
        : `GitHub returned HTTP ${String(response.status)}. Check the public repository and revision.`,
    )
  }
  return await response.json()
}

async function github(url: string, immutable: boolean) {
  return fields(await githubJSON(url, immutable))
}

interface BlobEntry {
  path: string
  blob: string
  size: number
  mode: string
}

type Checkout = BuildRequest | Pick<BuildRequest, 'repository' | 'ref' | 'directory'>

function entries(tree: ReadonlyMap<string, unknown>, prefix: string, request: Checkout) {
  if (boolean(tree.get('truncated'))) {
    throw new Error('GitHub returned an incomplete source tree. Choose a smaller repository.')
  }
  const project = new Map<string, unknown>()
  for (const item of array(tree.get('tree'))) {
    const entry = fields(item)
    const full = string(entry.get('path'))
    if (full.startsWith(prefix) && entry.get('type') !== 'tree') {
      project.set(full.slice(prefix.length), item)
    }
  }
  // Docker Library recipe checkouts have no entry point and need their whole tree.
  const input = 'entry' in request ? dependencyInput(project, request) : undefined
  // Read only manifests first for an ambiguous workspace root. Applications
  // with their own entry or build recipe still get their complete checkout.
  const rootInstall = 'entry' in request && request.entry.replaceAll(SLASH, '') === 'pnpm-lock.yaml'
  if (rootInstall && !project.has('pnpm-lock.yaml')) {
    throw new Error('Missing pnpm-lock.yaml. Check the project directory and revision.')
  }
  const automaticWorkspace =
    'entry' in request &&
    !request.entry &&
    request.scripts !== 'skip' &&
    project.has('package.json') &&
    project.has('pnpm-lock.yaml') &&
    project.has('pnpm-workspace.yaml') &&
    !['Dockerfile', 'go.mod', 'package-lock.json', ...defaultEntries].some((file) =>
      project.has(file),
    )
  const probe =
    automaticWorkspace && [...project.keys()].filter((path) => WORKSPACE.test(path)).length > 1
  let limit = input || probe || rootInstall ? METADATA_MIB : 192
  const list: BlobEntry[] = []
  let total = 0
  function include(path: string) {
    const item = project.get(path)
    if (item === undefined) {
      return
    }
    project.delete(path)
    const entry = fields(item)
    if (entry.get('type') !== 'blob') {
      throw new Error(`Submodule ${path} requires a separate checkout.`)
    }
    const size = number(entry.get('size'))
    total += size
    if (!Number.isSafeInteger(size) || size < 0 || total > limit * MIB || list.length >= 10000) {
      throw new Error(
        `Project exceeds the ${String(limit)} MiB or 10,000 file limit. Choose a subdirectory.`,
      )
    }
    list.push({
      path: pathOf(path),
      size,
      blob: hash(entry.get('sha')),
      mode: string(entry.get('mode') ?? '100644'),
    })
  }
  for (const path of project.keys()) {
    if (
      probe || rootInstall
        ? path === 'package.json' ||
          path === 'pnpm-lock.yaml' ||
          path === 'pnpm-workspace.yaml' ||
          (rootInstall ? path.endsWith('/package.json') && pnpmPath(path) : WORKSPACE.test(path))
        : !input || needsInput(input, path)
    ) {
      include(path)
    }
  }
  if (list.length === 0) {
    throw new Error('The selected project directory contains no files.')
  }
  function remaining() {
    limit = 192
    for (const path of project.keys()) {
      include(path)
    }
  }
  if (!probe && !list.some((item) => item.mode === '120000')) {
    project.clear()
  }
  return { list, input, include, probe, remaining, automaticWorkspace, rootInstall }
}

// Resolve symlinks to regular files within the selected tree. Never create links in the guest.
function linkTarget(path: string, value: Uint8Array): string {
  const target = new TextDecoder().decode(value)
  const parts = path.split('/').slice(0, -1)
  for (const part of target.split('/')) {
    if (!part || (part === '..' && parts.pop() === undefined)) {
      throw new Error(`Source link ${path} leaves the project.`)
    }
    if (part !== '.' && part !== '..') {
      parts.push(part)
    }
  }
  return parts.join('/')
}

// Without these files Bomscan would silently pick a different target or lose pins.
const REQUIRED = new Set([
  '.dockerignore',
  '.go-version',
  'Dockerfile',
  'Dockerfile.dockerignore',
  'bun.lock',
  'go.mod',
  'go.sum',
  'package-lock.json',
  'package.json',
  'pnpm-lock.yaml',
  'pnpm-workspace.yaml',
  'yarn.lock',
])
const GO_SOURCE = /(?<!_test)\.go$/u

/** Dependency scans and image recipes need every link they read. */
function requiredLinks(request: Checkout, input: DependencyInput | undefined, go: boolean) {
  if (input || !('entry' in request)) {
    return () => true
  }
  const selected = request.entry
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => part.replaceAll(SLASH, '') || '.')
  if (go) {
    // Without this file Go fetches modules instead of reading the vendored tree.
    selected.push('vendor/modules.txt')
  }
  return (path: string) => {
    const directory = path.slice(0, Math.max(path.lastIndexOf('/'), 0)) || '.'
    return (
      REQUIRED.has(path) ||
      selected.some((entry) => entry === path || entry.startsWith(`${path}/`)) ||
      // go list does not compile, so it cannot report a file missing from the package.
      (GO_SOURCE.test(path) && selected.includes(directory))
    )
  }
}

function resolveLinks(
  files: Map<string, Uint8Array>,
  links: ReadonlyMap<string, Uint8Array>,
  executables: Set<string>,
  required: (path: string) => boolean,
  log: BuildLog,
) {
  for (const path of links.keys()) {
    const chain = new Set<string>()
    let next = path
    try {
      while (!files.has(next)) {
        const link = links.get(next)
        if (!link) {
          throw new Error(`Source link ${path} does not point to a regular project file.`)
        }
        if (chain.has(next)) {
          throw new Error(`Source link cycle at ${next}.`)
        }
        chain.add(next)
        next = linkTarget(next, link)
      }
    } catch (error) {
      if (required(path) || !(error instanceof Error)) {
        throw error
      }
      log(`Skipped ${path}. ${error.message}`)
      continue
    }
    const data = files.get(next)
    if (data) {
      for (const alias of chain) {
        files.set(alias, data)
        if (executables.has(next)) {
          executables.add(alias)
        }
      }
    }
  }
}

/** Resolve one immutable Git tree. Raw blob downloads do not consume the REST request budget. */
export async function checkout(
  request: Checkout,
  log: BuildLog,
  started?: (go: boolean) => void,
): Promise<{
  files: Map<string, Uint8Array>
  executables: Set<string>
  name: string
  sha: string
  time: string
  input: DependencyInput | undefined
  workspace?: WorkspacePlan
  rootInstall?: boolean
}> {
  const [repo] = publicRepositoryNames([request.repository])
  if (repo === undefined) {
    throw new Error('Enter a public GitHub repository.')
  }
  const dir = request.directory.replaceAll(SLASH, '')
  const prefix = dir && dir !== '.' ? `${pathOf(dir)}/` : ''
  const ref = request.ref || 'HEAD'
  const api = `https://api.github.com/repos/${repo}`
  log(`Resolving ${repo} at ${ref}`, 1)
  const commit = await github(
    `${api}/commits/${encodeURIComponent(pathOf(ref))}?per_page=1`,
    HASH.test(ref),
  )
  const sha = hash(commit.get('sha'))
  const details = fields(commit.get('commit'))
  const tree = hash(fields(details.get('tree')).get('sha'))
  const date = string(fields(details.get('committer')).get('date'))
  const time = new Date(date).toISOString().replace('.000Z', 'Z')
  const { list, input, include, probe, remaining, automaticWorkspace, rootInstall } = entries(
    await github(`${api}/git/trees/${tree}?recursive=1`, true),
    prefix,
    request,
  )
  log(`Reading ${String(list.length)} files at ${sha}`, 3)
  const go = list.some((item) => item.path === 'go.mod')
  if (!input && !probe) {
    started?.(go)
  }
  let checkingWorkspace = probe
  const files = new Map<string, Uint8Array>()
  const links = new Map<string, Uint8Array>()
  const executables = new Set<string>()
  let next = 0
  async function fetchFiles(): Promise<void> {
    while (next < list.length) {
      const item = list[next++]
      if (!item) {
        return
      }
      const encoded = (prefix + item.path)
        .split('/')
        .map((part) => encodeURIComponent(part))
        .join('/')
      const url = `https://raw.githubusercontent.com/${repo}/${sha}/${encoded}`
      // oxlint-disable-next-line no-await-in-loop -- bound parallel downloads.
      const bytes = await download({ ...item, url })
      if (item.mode === '100755') {
        executables.add(item.path)
      }
      if (item.mode === '120000') {
        links.set(item.path, bytes)
        if (input) {
          include(linkTarget(item.path, bytes))
        }
      } else {
        files.set(item.path, bytes)
      }
      const done = files.size + links.size
      if (done % Math.ceil(list.length / 50) === 0 || done === list.length) {
        log(
          `Verified ${String(done)} / ${String(list.length)} files`,
          3 + ((checkingWorkspace ? 4 : 21) * done) / list.length,
        )
      }
    }
  }
  const name = (prefix ? dir : repo).split('/').at(-1) ?? 'build'
  // Most files take one round trip. HTTP/2 multiplexes them on one connection.
  const fetchBatch = async () =>
    await Promise.all(Array.from({ length: Math.min(list.length - next, 64) }, fetchFiles))
  await fetchBatch()
  if (rootInstall) {
    if (links.size > 0) {
      throw new Error('A pnpm production install needs regular manifests and lockfiles.')
    }
    return { files, executables, name, sha, time, input, rootInstall }
  }
  if (probe) {
    const workspace = links.size === 0 ? workspacePlan(files) : undefined
    if (workspace) {
      return { files, executables, sha, time, name, input, workspace }
    }
    remaining()
    checkingWorkspace = false
    log(`Reading the full project (${String(list.length)} files)`, 7)
    await fetchBatch()
  }
  resolveLinks(files, links, executables, requiredLinks(request, input, go), log)
  if (input && links.size > 0) {
    let size = 0
    for (const [path, bytes] of files) {
      if (needsInput(input, path)) {
        size += bytes.byteLength
      } else {
        files.delete(path)
      }
    }
    if (size > METADATA_MIB * MIB) {
      throw new Error('Resolved dependency files exceed the 16 MiB limit.')
    }
  }
  if (automaticWorkspace && !declaredRootEntry(files) && nextRoutes(files).length === 0) {
    const workspace = workspacePlan(files, 'fallback')
    if (workspace) {
      return { files, executables, name, sha, time, input, workspace }
    }
  }
  return { files, executables, name, sha, time, input }
}

const releaseTag = /^v\d+\.\d+\.\d+(?:-[\w.-]+)?$/u

/** A branch named like a release is not sufficient evidence for a module version. */
export async function verifiedRelease(
  request: BuildRequest,
  sha: string,
  checkoutTime?: string,
): Promise<{ time: string; tag: string } | null> {
  const [repo] = publicRepositoryNames([request.repository])
  const tag = request.ref
  if (repo === undefined || (request.directory && request.directory !== '.')) {
    return null
  }
  const api = `https://api.github.com/repos/${repo}`
  // A shallow checkout can have a tag even when selected by branch or commit.
  // GitHub returns the peeled commit alongside each tag.
  if (!releaseTag.test(tag) && checkoutTime !== undefined) {
    const tags = array(await githubJSON(`${api}/tags?per_page=100`, false))
    const matches = tags
      .map((item) => fields(item))
      .filter(
        (item) =>
          releaseTag.test(string(item.get('name'))) &&
          hash(fields(item.get('commit')).get('sha')) === sha,
      )
    if (matches.length > 1) {
      throw new Error('Multiple release tags match the checkout. Choose a tag.')
    }
    const [match] = matches
    return match ? { tag: string(match.get('name')), time: checkoutTime } : null
  }
  if (!releaseTag.test(tag)) {
    return null
  }
  // Ask GitHub to peel annotated tags, and compare to the immutable tree we read.
  const resolved = await github(
    `${api}/commits/refs%2Ftags%2F${encodeURIComponent(tag)}?per_page=1`,
    false,
  )
  if (hash(resolved.get('sha')) !== sha) {
    throw new Error('Release tag does not match the source checkout.')
  }
  const date = string(fields(fields(resolved.get('commit')).get('committer')).get('date'))
  return { time: new Date(date).toISOString().replace('.000Z', 'Z'), tag }
}
