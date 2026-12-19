import { array, boolean, fields, number, string } from '../../shared/json.ts'
import { download } from './inputs.ts'

const ORIGIN = /^https:\/\/(?<host>github\.com|gitlab\.com)\/(?<repo>[\w.-]+(?:\/[\w.-]+)+)$/u
const BAD_PATH = /(?:^|\/)\.{0,2}(?:\/|$)|[\\\p{Cc}]/u
const HASH = /^[a-f\d]{40}$/u
const SUFFIX = /\.git$/u
const MAX_BYTES = 500 * 1024 * 1024

interface Source {
  path: string
  url: string
  blob: string
  size: number
}

async function sourceResponse(url: string): Promise<Response> {
  const response = await fetch(url, {
    cache: 'force-cache',
    credentials: 'omit',
    redirect: 'error',
  })
  if (!response.ok) {
    throw new Error(`Module source failed with HTTP ${String(response.status)} at ${url}.`)
  }
  return response
}

function source(item: unknown): { path: string; blob: string } | null {
  const entry = fields(item)
  if (entry.get('type') !== 'blob' || entry.get('mode') === '120000') {
    return null
  }
  const path = string(entry.get('path'))
  const blob = string(entry.get('sha'))
  if (BAD_PATH.test(path) || !HASH.test(blob)) {
    throw new Error('Invalid module source path or hash.')
  }
  return { path, blob }
}

async function github(repo: string, hash: string): Promise<Source[]> {
  const response = await sourceResponse(
    `https://api.github.com/repos/${repo}/git/trees/${hash}?recursive=1`,
  )
  const data = fields(await response.json())
  if (boolean(data.get('truncated'))) {
    throw new Error('GitHub returned an incomplete module tree.')
  }
  const list: Source[] = []
  for (const item of array(data.get('tree'))) {
    const file = source(item)
    if (file) {
      const encoded = file.path
        .split('/')
        .map((segment) => encodeURIComponent(segment))
        .join('/')
      list.push({
        ...file,
        size: number(fields(item).get('size')),
        url: `https://raw.githubusercontent.com/${repo}/${hash}/${encoded}`,
      })
    }
  }
  return list
}

// GitLab's public repository archive serves the commit in one request. Keep
// LFS pointers as Git stores them. The Go bridge checks the commit and go.sum.
async function gitlab(repo: string, hash: string): Promise<Uint8Array<ArrayBuffer>> {
  const project = encodeURIComponent(repo)
  const response = await sourceResponse(
    `https://gitlab.com/api/v4/projects/${project}/repository/archive.tar.gz?sha=${hash}&include_lfs_blobs=false`,
  )
  if (!response.body) {
    throw new Error('Empty GitLab archive.')
  }
  const chunks: Uint8Array<ArrayBuffer>[] = []
  let total = 0
  for await (const chunk of response.body) {
    total += chunk.byteLength
    if (total > MAX_BYTES) {
      throw new Error('GitLab archive exceeds 500 MiB.')
    }
    chunks.push(chunk)
  }
  return new Uint8Array(await new Blob(chunks).arrayBuffer())
}

/** The module proxy supplies the Git commit. cmd/go creates a canonical module
 * ZIP from regular files, excluding nested modules, vendored code and links. */
export async function readOrigin(
  url: string,
  hash: string,
  subdir: string,
  log: (message: string) => void,
): Promise<[string, Uint8Array][] | Uint8Array<ArrayBuffer>> {
  const origin = ORIGIN.exec(url)?.groups
  const repo = origin?.['repo']?.replace(SUFFIX, '')
  const lab = origin?.['host'] === 'gitlab.com'
  if (
    repo === undefined ||
    BAD_PATH.test(repo) ||
    (!lab && repo.split('/').length !== 2) ||
    !HASH.test(hash) ||
    (subdir && BAD_PATH.test(subdir))
  ) {
    throw new Error('Expected a public GitHub or GitLab module at a full commit hash.')
  }
  if (lab) {
    log(`Reading GitLab archive for ${repo}`)
    return await gitlab(repo, hash)
  }
  const files = await github(repo, hash)
  const prefix = subdir ? `${subdir}/` : ''
  // A monorepo's nested modules can exceed the size limit by themselves.
  // cmd/go omits these files from the ZIP. Skip downloading them too.
  const paths = new Set(files.map((file) => file.path))
  const selected = files.filter(({ path }) => {
    if (!path.startsWith(prefix)) {
      return false
    }
    for (let i = path.lastIndexOf('/'); i >= prefix.length; i = path.lastIndexOf('/', i - 1)) {
      if (paths.has(`${path.slice(0, i)}/go.mod`)) {
        return false
      }
    }
    return true
  })
  if (selected.length === 0) {
    throw new Error('Empty module source tree.')
  }
  if (prefix && !selected.some((file) => file.path === `${prefix}LICENSE`)) {
    const license = files.find((file) => file.path === 'LICENSE')
    if (license) {
      selected.push(license)
    }
  }
  if (selected.reduce((total, file) => total + file.size, 0) > MAX_BYTES) {
    throw new Error('Module exceeds 500 MiB.')
  }
  const report = (count: number): void => {
    log(`${repo} · ${String(count)} / ${String(selected.length)} files`)
  }
  report(0)
  // Repeated paths in generated SDKs often share a Git object. Download and
  // verify it once, but keep all paths in Go's module checksum and size limit.
  const groups = Map.groupBy(selected, (file) => `${file.blob}:${String(file.size)}`)
  const queue = groups.values()
  let total = 0
  const result: [string, Uint8Array][] = []
  let stopped = false
  async function next(): Promise<void> {
    for (const group of queue) {
      const file = group[0]
      if (stopped || !file) {
        return
      }
      // oxlint-disable-next-line no-await-in-loop -- bound simultaneous module downloads.
      const bytes = await download(file)
      total += bytes.length * group.length
      if (total > MAX_BYTES) {
        throw new Error('Module exceeds 500 MiB.')
      }
      for (const { path } of group) {
        result.push([path === 'LICENSE' ? path : path.slice(prefix.length), bytes])
        if (result.length % 100 === 0 || result.length === selected.length) {
          report(result.length)
        }
      }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(groups.size, 32) }, next))
  } finally {
    stopped = true
  }
  return result
}
