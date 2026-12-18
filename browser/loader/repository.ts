import { bunPackages, bunPeers, workspaceScopes } from '../../server/bun-lock.ts'
import type { Scope } from '../../server/bun-lock.ts'
import type { CoveredLockfile, LockfileCoverage } from '../../server/lockfile-coverage.ts'
import { lockfileSupport } from '../../server/lockfile-formats.ts'
import { npmPeers } from '../../server/npm-lock.ts'
import { pnpmPackages, pnpmPeers, pnpmScopes, pnpmWorkspaces } from '../../server/pnpm-lock.ts'
import { array, boolean, fields, number, parse, string } from '../../shared/json.ts'
import type { FindingLocation } from '../../shared/osv-findings.ts'
import { RepositoryProblem } from '../../shared/repository-problem.ts'
import { publicRepositoryNames } from '../../shared/settings-model.ts'
import type { ScanRequest } from './scan.ts'

const FILES = new Set([
  'bun.lock',
  'pnpm-lock.yaml',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'go.mod',
])
// Even with authenticated GitHub access, bound optional reads to one public API allowance.
const MANIFEST_LIMIT = 60
const LIMIT = 16 * 1024 * 1024
const SHA = /^[a-f\d]{40}$/u
const NPM = /^(?<name>(?:@[\w.-]+\/)?[\w.-]+)@(?<version>\d+\.\d+\.\d+[\w.+-]*)$/u
const LINES = /\r?\n/u
const SPACE = /\s+/u
const GO_VERSION = /^v\d+\.\d+\.\d+[\w.+-]*$/u

interface Component {
  type: 'library'
  name: string
  version: string
  purl: string
}

function npmScopes(text: string): Map<string, Scope> {
  const lock = fields(parse(text))
  if (!lock.has('packages')) {
    throw new Error('Expected npm lockfile version 2 or 3.')
  }
  const packages = new Map<string, Scope>()
  for (const [path, entry] of fields(lock.get('packages'))) {
    const start = path.lastIndexOf('node_modules/')
    if (start === -1) {
      continue
    }
    const pkg = fields(entry)
    if (pkg.get('link') !== true) {
      const name = string(pkg.get('name') ?? path.slice(start + 'node_modules/'.length))
      const id = `${name}@${string(pkg.get('version') ?? '')}`
      if (packages.get(id) !== 'runtime') {
        packages.set(id, pkg.get('dev') === true ? 'dev' : 'runtime')
      }
    }
  }
  return packages
}

// Only declared module requirements have a known version. Apply versioned and
// wildcard replacements before querying OSV and count local replacements as skipped.
function goModules(text: string): string[] {
  const requires: string[] = []
  const replacements = new Map<string, string>()
  let block = ''
  for (const line of text.split(LINES)) {
    const comment = line.indexOf('//')
    const raw = (comment === -1 ? line : line.slice(0, comment)).trim()
    if (raw === '') {
      continue
    }
    if (raw === ')') {
      block = ''
      continue
    }
    const parts = raw.split(SPACE)
    const directive = block === '' ? (parts.shift() ?? '') : block
    if (parts[0] === '(') {
      block = directive
    } else if (directive === 'require') {
      requires.push(parts.join(' '))
    } else if (directive === 'replace') {
      const arrow = parts.indexOf('=>')
      if (arrow < 1) {
        throw new Error('Invalid Go module replacement.')
      }
      replacements.set(parts.slice(0, arrow).join(' '), parts.slice(arrow + 1).join(' '))
    }
  }
  return requires.map(
    (entry) =>
      replacements.get(entry) ?? replacements.get(entry.slice(0, entry.indexOf(' '))) ?? entry,
  )
}

function extract(
  file: string,
  text: string,
  manifests: ReadonlyMap<string, string>,
  add: (component: Component, scope: Scope | null, peer?: boolean) => void,
): number {
  let skipped = 0
  if (file === 'go.mod') {
    for (const entry of new Set(goModules(text))) {
      const [name, version, ...extra] = entry.split(' ')
      if (
        name === undefined ||
        version === undefined ||
        !GO_VERSION.test(version) ||
        extra.length > 0
      ) {
        skipped += 1
        continue
      }
      const purl = `pkg:golang/${name
        .split('/')
        .map((part) => encodeURIComponent(part))
        .join('/')}@${version}`
      add({ type: 'library', name, version, purl }, null)
    }
    return skipped
  }

  let entries: Iterable<string>
  let peers: Set<string>
  let scopes = new Map<string, Scope>()
  if (file === 'bun.lock') {
    entries = bunPackages(text)
    peers = bunPeers(text)
    for (const [id, workspaces] of workspaceScopes(text)) {
      scopes.set(id, [...workspaces.values()].includes('runtime') ? 'runtime' : 'dev')
    }
  } else if (file === 'pnpm-lock.yaml') {
    entries = pnpmPackages(text)
    peers = pnpmPeers(text, manifests)
    scopes = pnpmScopes(text) ?? scopes
  } else {
    scopes = npmScopes(text)
    peers = npmPeers(text)
    entries = scopes.keys()
  }
  for (const entry of entries) {
    const match = NPM.exec(entry)?.groups
    const name = match?.['name']
    const version = match?.['version']
    if (name !== undefined && version !== undefined) {
      const purl = `pkg:npm/${name.replace('@', '%40')}@${version}`
      add({ type: 'library', name, version, purl }, scopes.get(entry) ?? null, peers.has(entry))
    } else {
      skipped += 1
    }
  }
  return skipped
}

interface RepositoryScan {
  title: string
  description: string
  excluded: string
  document: unknown
  coverage: LockfileCoverage
  locations: Map<string, FindingLocation[]>
}

// Adding a repository only checks the tree. A scan reads its own HEAD and pins every blob to it.
async function repositoryFiles(name: string, signal: AbortSignal, request: ScanRequest) {
  const [repo] = publicRepositoryNames([name])
  const base = `https://api.github.com/repos/${repo}/git/`
  let remaining = Number.POSITIVE_INFINITY
  async function github(path: string): Promise<Response> {
    const response = await request(base + path, {
      credentials: 'omit',
      headers: {
        Accept: path.startsWith('blobs/')
          ? 'application/vnd.github.raw+json'
          : 'application/vnd.github+json',
      },
      signal,
    })
    if (path.startsWith('trees/')) {
      if (response.status === 404) {
        throw new RepositoryProblem(
          'not-found',
          'Repository not found or inaccessible. Check the owner, repository name and GitHub access.',
        )
      }
      if (response.status === 409) {
        throw new RepositoryProblem('empty', 'Empty repository. Add a commit before scanning.')
      }
    }
    remaining = Number(response.headers.get('x-ratelimit-remaining') ?? Number.POSITIVE_INFINITY)
    if (
      response.status === 429 ||
      (response.status === 403 && (remaining === 0 || response.headers.has('retry-after')))
    ) {
      const reset = Number(response.headers.get('x-ratelimit-reset'))
      const when = reset > 0 ? `, resets at ${new Date(reset * 1000).toISOString()}` : ''
      throw new Error(
        `GitHub ${response.status} rate limit reading ${repo} (public API limit)${when}.`,
      )
    }
    if (response.status === 401 || response.status === 403) {
      throw new RepositoryProblem(
        'access',
        `GitHub denied access (HTTP ${response.status}). Check your GitHub credentials and permissions.`,
      )
    }
    if (!response.ok) {
      throw new Error(`GitHub returned HTTP ${response.status}. Try the scan again.`)
    }
    return response
  }

  // Fetch blobs by the SHA in this tree, even if HEAD moves during the scan.
  const tree = fields(await (await github('trees/HEAD?recursive=1')).json())
  if (boolean(tree.get('truncated'))) {
    throw new RepositoryProblem(
      'limit',
      'GitHub returned an incomplete file list. Import an SBOM for this repository.',
    )
  }
  const files = []
  const lockfiles: CoveredLockfile[] = []
  const manifests = new Map<string, { sha: string; size: number }>()
  let bytes = 0
  for (const item of array(tree.get('tree'))) {
    const entry = fields(item)
    const path = string(entry.get('path'))
    const file = path.slice(path.lastIndexOf('/') + 1)
    if (
      entry.get('type') !== 'blob' ||
      (file !== 'package.json' && lockfileSupport(path) === null)
    ) {
      continue
    }
    if (file === 'package.json') {
      if (entry.get('mode') !== '120000') {
        manifests.set(path, { sha: string(entry.get('sha')), size: number(entry.get('size')) })
      }
      continue
    }
    if (!FILES.has(file) || entry.get('mode') === '120000') {
      lockfiles.push({
        path,
        state: 'unsupported',
        kept: false,
        problem: 'The browser scanner cannot read this format or symbolic link.',
      })
      continue
    }
    const sha = string(entry.get('sha'))
    if (!SHA.test(sha)) {
      throw new Error('GitHub returned an invalid file identifier.')
    }
    bytes += number(entry.get('size'))
    files.push({ file, path, sha })
  }
  if (files.length === 0) {
    const first = lockfiles[0]
    throw new RepositoryProblem(
      'unsupported',
      first
        ? `${first.path} cannot be read in Direct mode.`
        : 'No supported lockfiles found. Direct scans need an npm, pnpm or Bun lockfile or go.mod.',
    )
  }
  if (bytes > LIMIT) {
    throw new RepositoryProblem(
      'limit',
      'The lockfiles exceed the 16 MiB browser limit. Import an SBOM or use the CLI.',
    )
  }
  return {
    repo: string(repo),
    files,
    lockfiles,
    manifests,
    github,
    remaining: () => remaining,
    bytes,
  }
}

async function githubSbom(
  name: string,
  signal: AbortSignal,
  progress: (message: string) => void,
  request: ScanRequest = fetch,
): Promise<RepositoryScan> {
  const listing = await repositoryFiles(name, signal, request)
  const { repo, files, lockfiles, manifests, github } = listing
  let bytes = listing.bytes
  const partial: string[] = []
  const peerProblems: string[] = []
  const components = new Map<string, Component>()
  const locations = new Map<string, FindingLocation[]>()
  let manifestCount = 0
  async function workspaceManifests(
    path: string,
    text: string,
    pending: number,
  ): Promise<Map<string, string>> {
    const directory = path.slice(0, path.lastIndexOf('/') + 1)
    const result = new Map<string, string>()
    for (const workspace of pnpmWorkspaces(text)) {
      const relative = workspace === '.' ? 'package.json' : `${workspace}/package.json`
      const manifest = manifests.get(directory + relative)
      if (!manifest) {
        continue
      }
      const remaining = listing.remaining()
      // Leave enough requests for the pending lockfiles and one more tree and lockfile refresh.
      const reserve = pending + 1 + files.length
      const requestLimit = Number.isFinite(remaining) ? MANIFEST_LIMIT : 6
      let reason = ''
      if (bytes + manifest.size > LIMIT) {
        reason = 'The next manifest would exceed the 16 MiB limit.'
      } else if (remaining <= reserve) {
        reason = 'Bomscan reserved the remaining GitHub requests for lockfiles.'
      } else if (manifestCount >= requestLimit) {
        reason = `Bomscan stopped after ${requestLimit} workspace manifests.`
      }
      if (reason) {
        peerProblems.push(`Peer labels may be incomplete for ${path}. ${reason}`)
        break
      }
      try {
        if (!SHA.test(manifest.sha)) {
          throw new Error('GitHub returned an invalid file identifier.')
        }
        manifestCount += 1
        bytes += manifest.size
        // oxlint-disable-next-line no-await-in-loop -- Keep one GitHub request in flight.
        const content = await (await github(`blobs/${manifest.sha}`)).text()
        fields(parse(content))
        result.set(workspace, content)
      } catch (error) {
        signal.throwIfAborted()
        const detail = error instanceof Error ? error.message : 'Invalid manifest.'
        peerProblems.push(`Could not read peer labels from ${directory}${relative}. ${detail}`)
        break
      }
    }
    return result
  }
  for (const [index, { file, path, sha }] of files.entries()) {
    progress(`Reading ${path} (${index + 1} of ${files.length})`)
    try {
      // oxlint-disable-next-line no-await-in-loop -- Parse each lockfile before loading the next into memory.
      const text = await (await github(`blobs/${sha}`)).text()
      let context = new Map<string, string>()
      if (file === 'pnpm-lock.yaml') {
        // oxlint-disable-next-line no-await-in-loop -- Resolve peers while this lockfile is in memory.
        context = await workspaceManifests(path, text, files.length - index - 1)
      }
      const skipped = extract(file, text, context, (component, scope, peer) => {
        const { purl } = component
        components.set(purl, component)
        const found = locations.get(purl) ?? []
        found.push({ kind: 'lockfile', path, scope, ...(peer === true ? { peer: true } : {}) })
        locations.set(purl, found)
      })
      lockfiles.push({ path, state: 'read', kept: false, problem: null })
      if (skipped > 0) {
        partial.push(
          `Skipped ${skipped} ${skipped === 1 ? 'dependency' : 'dependencies'} without a supported registry version in ${path}.`,
        )
      }
    } catch (error) {
      signal.throwIfAborted()
      if (error instanceof RepositoryProblem) {
        throw error
      }
      const detail = error instanceof Error ? error.message : 'Invalid lockfile.'
      throw new Error(`Could not read ${path}. ${detail}`, { cause: error })
    }
  }
  const unsupported = lockfiles.filter((lock) => lock.state === 'unsupported')
  const warnings =
    unsupported.length === 0
      ? []
      : [`Skipped unsupported files including ${unsupported.map((lock) => lock.path).join(', ')}.`]
  return {
    title: string(repo),
    description: `GitHub · ${files.length} ${files.length === 1 ? 'lockfile' : 'lockfiles'} · Repository dependencies only`,
    excluded: [...warnings, ...partial].join(' '),
    coverage: {
      checkedAt: Date.now(),
      collected: true,
      complete: unsupported.length === 0 && partial.length === 0,
      problem: null,
      treeProblem: partial.length === 0 ? null : partial.join(' '),
      ...(peerProblems.length > 0 ? { peerProblem: peerProblems.join(' ') } : {}),
      lockfiles,
    },
    locations,
    document: {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: {
        component: { type: 'application', name: repo },
        properties: files.map(({ path, sha }) => ({
          name: 'bomscan:lockfile',
          value: `${path}@${sha}`,
        })),
      },
      components: [...components.values()],
    },
  }
}

async function checkRepository(
  name: string,
  signal: AbortSignal,
  request: ScanRequest,
): Promise<RepositoryProblem | null> {
  try {
    await repositoryFiles(name, signal, request)
    return null
  } catch (error) {
    signal.throwIfAborted()
    // A valid project may still have Dockerfiles for the Linux engine.
    if (
      error instanceof RepositoryProblem &&
      (error.reason === 'unsupported' || error.reason === 'empty' || error.reason === 'limit')
    ) {
      return error
    }
    const reason =
      error instanceof Error ? error.message : 'GitHub could not check this repository.'
    throw new Error(`${name}: ${reason}`, { cause: error })
  }
}

export { checkRepository, extract as extractLockfile, githubSbom }
