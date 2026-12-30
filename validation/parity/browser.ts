import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFile, readlink } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join } from 'node:path'
import { pipeline } from 'node:stream/promises'

import { array, fields, parse, string } from '../../shared/json.ts'
import type { Project, Result } from './comparison.ts'
import { replay } from './offline.ts'

const spaces = / +/u
const asset = /^\/pilot\/[\w.-]+$/u

// Serve the pinned checkout to the browser worker. This avoids two GitHub
// API requests per case and thousands of raw downloads. Blob checks still run.
function mirror(project: Project, source: string) {
  const repository = project.repository.toLowerCase()
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: source, encoding: 'utf8', maxBuffer: 16 * 1024 ** 2 })
  const [sha, tree, date] = git('show', '-s', '--format=%H %T %cI', 'HEAD').trim().split(' ')
  if (sha !== project.commit) {
    throw new Error('Wrong native revision')
  }
  const items = git('ls-tree', '-rlz', 'HEAD')
    .split('\0')
    .filter(Boolean)
    .map((line) => {
      const tab = line.indexOf('\t')
      const [mode, type, hash, size] = line.slice(0, tab).split(spaces)
      return { path: line.slice(tab + 1), mode, type, sha: hash, size: Number(size) }
    })
  const files = new Map(items.map((item) => [item.path, item]))
  return async (url: URL) => {
    const path = decodeURIComponent(url.pathname)
    if (path === `/repos/${repository}/commits/${sha}`) {
      return JSON.stringify({ sha, commit: { tree: { sha: tree }, committer: { date } } })
    }
    if (path === `/repos/${repository}/git/trees/${tree}`) {
      return JSON.stringify({ tree: items, truncated: false })
    }
    const prefix = `/${repository}/${sha}/`
    const item = path.startsWith(prefix) ? files.get(path.slice(prefix.length)) : undefined
    if (item?.type !== 'blob') {
      throw new Error(`Unexpected checkout request ${path}`)
    }
    const file = join(source, item.path)
    return item.mode === '120000' ? await readlink(file) : await readFile(file)
  }
}

// Large ZIPs redirect to storage without browser CORS headers. Serve only
// archives pinned by this checkout. The worker's Go SDK still verifies go.sum.
function goArchives(source: string) {
  const sums = execFileSync('git', ['show', 'HEAD:go.sum'], { cwd: source, encoding: 'utf8' })
  const archives = new Map<string, URL>()
  for (const line of sums.split('\n')) {
    const [name, version, digest] = line.split(' ')
    if (
      name !== undefined &&
      version !== undefined &&
      !version.endsWith('/go.mod') &&
      digest?.startsWith('h1:') === true
    ) {
      const path = `/${name}/@v/${version}.zip`
      const archive = new URL('https://proxy.golang.org')
      archive.pathname = path.replaceAll(/[A-Z]/gu, (letter) => `!${letter.toLowerCase()}`)
      archives.set(archive.pathname, archive)
    }
  }
  return archives
}

function redirect(repository: string) {
  return `
const network = globalThis.fetch
globalThis.fetch = (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input, location.href)
  if (url.href.startsWith('https://api.github.com/repos/${repository}/') || url.href.startsWith('https://raw.githubusercontent.com/${repository}/'))
    return network('/source' + url.pathname, init)
  if (url.origin === 'https://proxy.golang.org' && url.pathname.endsWith('.zip'))
    return network('/modules' + url.pathname, init)
  return network(input, init)
}
`
}

export async function browser(
  project: Project,
  source: string,
  work: string,
  client: string,
): Promise<Result> {
  const checkout = project.store === undefined ? mirror(project, source) : undefined
  const archives = project.language === 'Go' ? goArchives(source) : undefined
  const result = Promise.withResolvers<Result>()
  async function handle(req: IncomingMessage, res: ServerResponse) {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const path = url.pathname
      if (path === '/') {
        res.setHeader('content-type', 'text/html')
        res.end('<script type="module" src="/client.js"></script>')
      } else if (path === '/request') {
        res.end(
          JSON.stringify({
            repository: project.repository,
            ref: project.commit,
            entry: project.automatic === true ? '' : project.entry,
            workspace: project.workspace,
            binary: project.store === undefined ? undefined : project.entry,
          }),
        )
      } else if (path === '/binary' && project.store !== undefined) {
        res.end(await readFile(source))
      } else if (path.startsWith('/modules/') && archives) {
        const archive = archives.get(decodeURIComponent(path.slice('/modules'.length)))
        if (archive === undefined) {
          res.writeHead(404).end()
          return
        }
        const response = await fetch(archive)
        res.writeHead(response.status)
        if (response.body) {
          await pipeline(response.body, res)
        } else {
          res.end()
        }
      } else if (path.startsWith('/source/') && checkout) {
        url.pathname = path.slice('/source'.length)
        res.end(await checkout(url))
      } else if ((path === '/result' || path === '/offline') && req.method === 'POST') {
        let body = ''
        req.setEncoding('utf8')
        for await (const part of req) {
          body += part
        }
        if (path === '/offline') {
          res.end(JSON.stringify(await replay(array(parse(body)), join(work, 'browser-db'))))
          return
        }
        const data = fields(parse(body))
        res.end()
        if (data.has('error')) {
          result.reject(new Error(string(data.get('error'))))
        } else {
          const list = (key: string) => array(data.get(key)).map((value) => string(value))
          result.resolve({
            ...(project.store === undefined ? {} : { embedded: list('embedded') }),
            scope: archives
              ? [
                  ...list('scope'),
                  'Pinned Go module archives served from proxy.golang.org through loopback and verified by the browser Go SDK.',
                ]
              : list('scope'),
            partial: data.get('partial') === true,
            packages: list('packages'),
            findings: list('findings'),
            unversioned: list('unversioned'),
            unversionedSources: list('unversionedSources'),
            probes: list('probes'),
          })
        }
      } else if (path === '/client.js' || path === '/unkernel.wasm' || asset.test(path)) {
        res.setHeader(
          'content-type',
          path.endsWith('.wasm') ? 'application/wasm' : 'text/javascript',
        )
        if (path === '/pilot/run.js' && checkout) {
          res.end(
            redirect(project.repository.toLowerCase()) +
              (await readFile('browser/dist/pilot/run.js', 'utf8')),
          )
        } else {
          res.end(await readFile(path === '/client.js' ? client : join('browser/dist', path)))
        }
      } else {
        res.writeHead(404).end()
      }
    } catch (error) {
      if (res.headersSent) {
        res.destroy()
      } else {
        res.writeHead(500).end()
      }
      result.reject(error)
    }
  }
  const server = createServer((req, res) => {
    void handle(req, res)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (address === null || typeof address === 'string') {
    throw new Error('No loopback port')
  }
  const chrome = spawn(
    process.env['PLAYWRIGHT_MCP_EXECUTABLE_PATH'] ?? 'chromium',
    [
      '--headless',
      '--disable-background-networking',
      '--no-first-run',
      `--user-data-dir=${join(work, 'profile')}`,
      `http://127.0.0.1:${address.port}/`,
    ],
    { stdio: 'ignore' },
  )
  chrome.on('error', result.reject)
  chrome.on('exit', (code) => {
    result.reject(new Error(`Chromium exited ${String(code)}`))
  })
  const timer = setTimeout(() => {
    result.reject(new Error('Browser timed out'))
  }, 660000)
  try {
    return await result.promise
  } finally {
    clearTimeout(timer)
    server.close()
    server.closeAllConnections()
    if (chrome.kill()) {
      await once(chrome, 'exit')
    }
  }
}
