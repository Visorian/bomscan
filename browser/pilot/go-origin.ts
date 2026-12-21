import { array, boolean, fields, number, string } from '../../shared/json.ts'
import { buildCache, download, inputKey } from './inputs.ts'
import type { BuildLog } from './messages.ts'

const ORIGIN = /^https:\/\/(?<host>github\.com|gitlab\.com)\/(?<repo>[\w.-]+(?:\/[\w.-]+)+)$/u
const BAD_PATH = /(?:^|\/)\.{0,2}(?:\/|$)|[\\\p{Cc}]/u
const HASH = /^[a-f\d]{40}$/u
const SUFFIX = /\.git$/u
const MAX_BYTES = 500 * 1024 * 1024

interface OriginFile {
  path: string
  size: number
  open: () => Promise<Uint8Array>
}

interface Source {
  path: string
  url: string
  blob: string
  size?: number
  request?: () => Promise<Response>
}

async function tree(url: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(url, { ...init, credentials: 'omit', redirect: 'error' })
  if (response.status === 429) {
    throw new Error(
      `${new URL(url).hostname} rate-limited the module lookup (HTTP 429). Retry after the limit resets. Verified files stay cached.`,
    )
  }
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
  const blob = string(entry.get('sha'))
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

async function gitlabQuery(repo: string, selection: string, metadata: boolean) {
  const cache = metadata ? await buildCache() : null
  const url = 'https://gitlab.com/api/graphql'
  const request = JSON.stringify({
    query: `{project(fullPath:${JSON.stringify(repo)}){repository{${selection}}}}`,
  })
  // Cache immutable tree and size pages by the full query, including
  // the project, commit and cursor or paths.
  // download() already caches individual blobs after verification.
  let key = ''
  if (cache) {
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

// Listing a large module can exhaust the anonymous REST quota before the
// first file is read. Reserve REST for blobs above the GraphQL size limit.
async function gitlab(repo: string, hash: string): Promise<Source[]> {
  const base = `https://gitlab.com/api/v4/projects/${encodeURIComponent(repo)}/repository`
  const list: Source[] = []
  const cursors = new Set<string>()
  let cursor: string | null = null
  for (let page = 1; page <= 1000; page++) {
    // oxlint-disable-next-line no-await-in-loop -- GitLab supplies the cursor for the next page.
    const result = await gitlabQuery(
      repo,
      `tree(ref:"${hash}",recursive:true){blobs(first:100,after:${JSON.stringify(cursor)}){pageInfo{hasNextPage endCursor} nodes{type mode path sha}}}`,
      true,
    )
    const blobs = fields(fields(result.get('tree')).get('blobs'))
    for (const entry of array(blobs.get('nodes'))) {
      const file = source(entry)
      if (file) {
        list.push({ ...file, url: `${base}/blobs/${file.blob}/raw` })
      }
    }
    const info = fields(blobs.get('pageInfo'))
    if (!boolean(info.get('hasNextPage'))) {
      return list
    }
    cursor = string(info.get('endCursor'))
    if (!cursor || cursors.has(cursor)) {
      throw new Error('Invalid GitLab tree pagination.')
    }
    cursors.add(cursor)
  }
  throw new Error('GitLab module exceeds 1,000 tree pages.')
}

async function gitlabBatches(repo: string, hash: string, unique: Source[]) {
  async function blobs(files: Source[], field: string) {
    const paths = JSON.stringify(files.map((file) => file.path))
    const result = await gitlabQuery(
      repo,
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
  // Blob IDs survive renames and revisions. Exclude hits from both queries.
  // download() still verifies each cached file against the new commit's tree.
  const cache = await buildCache()
  const cached = new Set((await cache?.keys())?.map((key) => key.url))
  const missing = unique.filter((file) => !cached.has(inputKey(file)))
  let chunk: Source[] = []
  let total = 0
  // 90 paths keep a blob query below the public complexity limit of 200.
  // Data batches can span size pages when large files split an earlier page.
  for (let i = 0; i < missing.length; i += 90) {
    const files = missing.slice(i, i + 90)
    // oxlint-disable-next-line no-await-in-loop -- limit pending GitLab metadata requests.
    const sizes = await blobs(files, 'size')
    for (const file of files) {
      const size = Number(sizes.get(file.path))
      if (!Number.isSafeInteger(size) || size < 0) {
        throw new Error('Invalid GitLab file size.')
      }
      file.size = size
      if (size > 10 * 1024 ** 2) {
        continue
      }
      if (chunk.length === 90 || total + size > 20 * 1024 ** 2) {
        batch(chunk)
        total = 0
        chunk = []
      }
      chunk.push(file)
      total += size
    }
  }
  batch(chunk)
}

/** The module proxy supplies the Git commit. cmd/go creates a canonical module
 * ZIP from regular files, excluding nested modules, vendored code and links. */
export async function readOrigin(
  url: string,
  hash: string,
  subdir: string,
  log: BuildLog,
): Promise<OriginFile[]> {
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
  // Repeated paths in generated SDKs often share a Git object. Download and
  // verify it once, but keep all paths in Go's module checksum and size limit.
  // Go opens go.mod first to check the language version. Keep it in the
  // first batch for the second read when writing the archive in tree order.
  const mod = `${prefix}go.mod`
  const ordered = selected.toSorted((a, b) => Number(b.path === mod) - Number(a.path === mod))
  const groups = [...Map.groupBy(ordered, (file) => `${file.blob}:${String(file.size)}`).values()]
  const filesByBlob = groups.flatMap((group) => group.slice(0, 1))
  if (lab) {
    await gitlabBatches(repo, hash, filesByBlob)
  }
  // modzip.Create checks sizes first, then reads files in order. Retain
  // only one batch of verified blobs while the archive is being written.
  const result: OriginFile[] = []
  let current: Source[] | undefined
  let pending: Promise<Uint8Array[]>
  let total = 0
  let completed = 0
  function reader(batch: Source[], index: number) {
    return async () => {
      if (current !== batch) {
        current = batch
        pending = Promise.all(batch.map(async (file) => await download(file, file.request)))
        await pending
        completed += batch.length
        if (completed % 100 < batch.length || completed === filesByBlob.length) {
          log(
            `${repo} · ${String(completed)} / ${String(filesByBlob.length)} blobs`,
            43 + (16 * completed) / filesByBlob.length,
          )
        }
      }
      const data = (await pending)[index]
      if (!data) {
        throw new Error('Missing module source.')
      }
      return data
    }
  }
  const parallel = lab ? 12 : 24
  for (let i = 0; i < filesByBlob.length; i += parallel) {
    const batch = filesByBlob.slice(i, i + parallel)
    for (const [index, file] of batch.entries()) {
      // GitLab omits cached blobs from the size query.
      // oxlint-disable-next-line no-await-in-loop -- count cached bytes without retaining their bodies.
      const size = file.size ?? (await download(file)).length
      const open = reader(batch, index)
      for (const { path } of groups[i + index] ?? []) {
        total += size
        if (total > MAX_BYTES) {
          throw new Error('Module exceeds 500 MiB.')
        }
        result.push({ path: path === 'LICENSE' ? path : path.slice(prefix.length), size, open })
      }
    }
  }
  return result
}
