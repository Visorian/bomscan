import { array, boolean, fields, number, string } from '../../shared/json.ts'
import { buildCache, download, inputKey } from './inputs.ts'
import type { BuildLog } from './messages.ts'
import { zipFiles } from './zip.ts'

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
  // 90 paths keep a blob query below the public complexity limit of 200.
  const pages = Array.from({ length: Math.ceil(missing.length / 90) }, (_, page) =>
    missing.slice(page * 90, (page + 1) * 90),
  )
  const queue = pages.values()
  async function measure() {
    for (const files of queue) {
      // oxlint-disable-next-line no-await-in-loop -- limit pending GitLab metadata requests.
      const sizes = await blobs(files, 'size')
      for (const file of files) {
        const size = Number(sizes.get(file.path))
        if (!Number.isSafeInteger(size) || size < 0) {
          throw new Error('Invalid GitLab file size.')
        }
        file.size = size
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(pages.length, 6) }, measure))
  let chunk: Source[] = []
  let total = 0
  // Data batches can span size pages when large files split an earlier page.
  for (const file of missing) {
    const size = file.size ?? 0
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
  batch(chunk)
}

/** The module proxy supplies the Git commit. Returns a ZIP of its regular files.
 * cmd/go applies the module's file rules and checks the result against go.sum. */
export async function readOrigin(
  url: string,
  hash: string,
  subdir: string,
  log: BuildLog,
): Promise<Uint8Array<ArrayBuffer>> {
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
  let total = 0
  function count(size: number, copies: number) {
    total += size * copies
    if (total > MAX_BYTES) {
      throw new Error('Module exceeds 500 MiB.')
    }
  }
  // Repeated paths in generated SDKs often share a Git object. Download and
  // verify it once, but keep all paths in Go's module checksum and size limit.
  const groups = [...Map.groupBy(selected, (file) => `${file.blob}:${String(file.size)}`).values()]
  if (lab) {
    await gitlabBatches(
      repo,
      hash,
      groups.flatMap((group) => group.slice(0, 1)),
    )
  }
  for (const group of groups) {
    count(group[0]?.size ?? 0, group.length)
  }
  const archive = zipFiles()
  const queue = groups.values()
  let completed = 0
  async function worker() {
    for (const group of queue) {
      const [file] = group
      if (!file) {
        return
      }
      // oxlint-disable-next-line no-await-in-loop -- bound parallel downloads.
      const bytes = await download(file, file.request)
      if (file.size === undefined) {
        // GitLab omits cached blobs from the size query.
        count(bytes.length, group.length)
      }
      // oxlint-disable-next-line no-await-in-loop -- keep few uncompressed files in memory.
      await archive.add(
        group.map(({ path }) => (path === 'LICENSE' ? path : path.slice(prefix.length))),
        bytes,
      )
      completed++
      if (completed % 100 === 0 || completed === groups.length) {
        log(
          `${repo} · ${String(completed)} / ${String(groups.length)} blobs`,
          43 + (16 * completed) / groups.length,
        )
      }
    }
  }
  // GitLab files share batched requests. More workers keep three in flight.
  await Promise.all(Array.from({ length: Math.min(groups.length, lab ? 270 : 64) }, worker))
  return archive.finish()
}
