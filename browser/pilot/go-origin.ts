import { array, boolean, fields, number, string } from '../../shared/json.ts'
import { buildCache, download } from './inputs.ts'

const ORIGIN = /^https:\/\/(?<host>github\.com|gitlab\.com)\/(?<repo>[\w.-]+(?:\/[\w.-]+)+)$/u
const BAD_PATH = /(?:^|\/)\.{0,2}(?:\/|$)|[\\\p{Cc}]/u
const HASH = /^[a-f\d]{40}$/u
const SUFFIX = /\.git$/u
const MAX_BYTES = 500 * 1024 * 1024

interface Source {
  path: string
  url: string
  blob: string
  size?: number
  request?: () => Promise<Response>
}

async function tree(url: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(url, { ...init, credentials: 'omit', redirect: 'error' })
  if (!response.ok) {
    throw new Error(`Module tree failed with HTTP ${String(response.status)} at ${url}.`)
  }
  return response
}

function source(item: unknown): { path: string; blob: string } | null {
  const entry = fields(item)
  if (entry.get('type') !== 'blob' || entry.get('mode') === '120000') {
    return null
  }
  const path = string(entry.get('path'))
  const blob = string(entry.get('sha') ?? entry.get('id'))
  if (BAD_PATH.test(path) || !HASH.test(blob)) {
    throw new Error('Invalid module source path or hash.')
  }
  return { path, blob }
}

async function github(repo: string, hash: string): Promise<Source[]> {
  const response = await tree(
    `https://api.github.com/repos/${repo}/git/trees/${hash}?recursive=1`,
    { cache: 'force-cache' },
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

// The REST tree lists Git blob IDs. Group identical inputs before asking
// for sizes and contents so large generated repositories stay within budget.
async function gitlab(repo: string, hash: string): Promise<Source[]> {
  const base = `https://gitlab.com/api/v4/projects/${encodeURIComponent(repo)}/repository`
  const list: Source[] = []
  const cache = await buildCache()
  for (let page = 1; page <= 1000; page++) {
    const url = `${base}/tree?ref=${hash}&recursive=true&per_page=100&page=${String(page)}`
    // oxlint-disable-next-line no-await-in-loop -- GitLab supplies the next page number.
    const response = await cache?.match(url)
    // oxlint-disable-next-line no-await-in-loop -- only fetch uncached pages of the immutable tree.
    const result = response ?? (await tree(url, { cache: 'force-cache' }))
    // oxlint-disable-next-line no-await-in-loop -- each page is checked before caching.
    const data: unknown = await result.json()
    for (const entry of array(data)) {
      const file = source(entry)
      if (file) {
        list.push({ ...file, url: `${base}/blobs/${file.blob}/raw` })
      }
    }
    const next = result.headers.get('x-next-page') ?? ''
    if (next && Number(next) !== page + 1) {
      throw new Error('Invalid GitLab tree pagination.')
    }
    if (cache && !response) {
      // oxlint-disable-next-line no-await-in-loop -- preserve the cursor alongside the data.
      await cache
        .put(url, Response.json(data, { headers: { 'x-next-page': next } }))
        .catch(() => null)
    }
    if (!next) {
      return list
    }
  }
  throw new Error('GitLab module exceeds 1,000 tree pages.')
}

async function gitlabBatches(repo: string, hash: string, unique: Source[]) {
  const cache = await buildCache()
  async function query(selection: string, metadata: boolean) {
    const url = 'https://gitlab.com/api/graphql'
    const request = JSON.stringify({
      query: `{project(fullPath:${JSON.stringify(repo)}){repository{${selection}}}}`,
    })
    // HTTP caches do not reuse GraphQL POSTs. Key size pages by
    // the complete query, including the project, commit and paths.
    // download() already caches individual blobs after verification.
    let key = ''
    if (metadata && cache) {
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(request))
      const id = btoa(String.fromCodePoint(...new Uint8Array(digest)))
      key = `${url}?sha256=${encodeURIComponent(id)}`
    }
    const hit = key ? await cache?.match(key) : undefined
    const response =
      hit ??
      (await tree(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: request,
      }))
    const json: unknown = await response.json()
    const body = fields(json)
    if (body.has('errors')) {
      throw new Error(string(fields(array(body.get('errors'))[0]).get('message')))
    }
    const project = fields(fields(body.get('data')).get('project'))
    const repository = fields(project.get('repository'))
    if (key && !hit) {
      await cache?.put(key, Response.json(json)).catch(() => null)
    }
    return repository
  }
  async function blobs(files: Source[], field: string) {
    const paths = JSON.stringify(files.map((file) => file.path))
    const result = await query(
      `blobs(ref:"${hash}",paths:${paths}){nodes{path ${field}}}`,
      field === 'size',
    )
    return new Map(
      array(fields(result.get('blobs')).get('nodes')).map((item) => {
        const entry = fields(item)
        return [string(entry.get('path')), string(entry.get(field))]
      }),
    )
  }
  // GitLab truncates individual files at 10 MiB and limits a query to 20 MiB.
  // Read larger files directly by blob ID. Only run a batch on a cache miss.
  function batch(files: Source[]) {
    let pending: Promise<Map<string, string>> | undefined
    async function read(path: string) {
      pending ??= blobs(files, 'base64EncodedBlob')
      const contents = await pending
      const data = atob(string(contents.get(path)))
      contents.delete(path)
      const bytes = new Uint8Array(data.length)
      for (let i = 0; i < data.length; i++) {
        bytes[i] = data.codePointAt(i) ?? 0
      }
      return new Response(bytes)
    }
    for (const file of files) {
      file.request = async () => await read(file.path)
    }
  }
  async function group(files: Source[]) {
    if (files.length === 0) {
      return
    }
    const sizes = await blobs(files, 'size')
    let chunk: Source[] = []
    let total = 0
    for (const file of files) {
      const size = Number(sizes.get(file.path))
      if (!Number.isSafeInteger(size) || size < 0) {
        throw new Error('Invalid GitLab file size.')
      }
      file.size = size
      if (size > 10 * 1024 ** 2) {
        continue
      }
      if (total + size > 20 * 1024 ** 2) {
        batch(chunk)
        total = 0
        chunk = []
      }
      chunk.push(file)
      total += size
    }
    batch(chunk)
  }
  // 90 paths keep a blob query below the public complexity limit of 200.
  for (let i = 0; i < unique.length; i += 90) {
    // oxlint-disable-next-line no-await-in-loop -- limit pending GitLab metadata requests.
    await group(unique.slice(i, i + 90))
  }
}

/** The module proxy supplies the Git commit. cmd/go creates a canonical module
 * ZIP from regular files, excluding nested modules, vendored code and links. */
export async function readOrigin(
  url: string,
  hash: string,
  subdir: string,
  log: (message: string) => void,
): Promise<[string, Uint8Array][]> {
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
  const files = lab ? await gitlab(repo, hash) : await github(repo, hash)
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
  if (selected.reduce((total, file) => total + (file.size ?? 0), 0) > MAX_BYTES) {
    throw new Error('Module exceeds 500 MiB.')
  }
  const report = (count: number): void => {
    log(`${repo} · ${String(count)} / ${String(selected.length)} files`)
  }
  report(0)
  // Repeated paths in generated SDKs often share a Git object. Download and
  // verify it once, but keep all paths in Go's module checksum and size limit.
  const groups = Map.groupBy(selected, (file) => `${file.blob}:${String(file.size)}`)
  if (lab) {
    const unique = [...groups.values()].flatMap((group) => group.slice(0, 1))
    await gitlabBatches(repo, hash, unique)
  }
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
      const bytes = await download(file, file.request)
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
    await Promise.all(Array.from({ length: Math.min(groups.size, lab ? 12 : 32) }, next))
  } finally {
    stopped = true
  }
  return result
}
