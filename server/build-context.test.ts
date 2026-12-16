import { execFile, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { access, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer as createHttpServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterEach, beforeEach, expect, it } from 'vitest'

import { bareCachePath, checkoutCommit } from './build-context.ts'
import { commitFile, createFixtureRepository, TAG } from './computed-fixture.ts'

let directory = ''
const MINUTE = 60_000
// A test's process tree is gone well before this; a hanging Git never settles at all.
const PROMPT = 15_000
const PID = /^\d+$/u
const GIT_FAILED = /git (fetch|ls-remote) failed/u

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'bomscan-build-context-test-'))
})

afterEach(async () => {
  await rm(directory, { force: true, maxRetries: 3, recursive: true })
}, 60_000)

async function git(cwd: string, ...args: string[]): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    execFile(
      'git',
      args,
      {
        cwd,
        env: {
          ...process.env,
          GIT_AUTHOR_EMAIL: 'test@example.com',
          GIT_AUTHOR_NAME: 'Test',
          GIT_COMMITTER_EMAIL: 'test@example.com',
          GIT_COMMITTER_NAME: 'Test',
          GIT_CONFIG_GLOBAL: '/dev/null',
          GIT_CONFIG_SYSTEM: '/dev/null',
        },
      },
      (error, stdout) => {
        if (error === null) {
          resolve(stdout.trim())
        } else {
          reject(new Error(`git ${args.join(' ')} failed`, { cause: error }))
        }
      },
    )
  })
}

it('checks out only the commit and the tags that point at it, as a tag-triggered CI job sees it', async () => {
  const source = join(directory, 'source')
  const tagged = await createFixtureRepository(source)
  const next = await commitFile(source, 'README.md', 'Next\n')
  const url = `file://${source}`

  const release = await checkoutCommit(
    { commit: tagged, timeout: MINUTE, token: null, url },
    join(directory, 'a'),
  )
  expect(release).toStrictEqual({ commit: tagged, tags: [TAG] })
  await expect(git(join(directory, 'a'), 'describe', '--tags', '--exact-match')).resolves.toBe(TAG)
  await expect(git(join(directory, 'a'), 'rev-list', '--count', 'HEAD')).resolves.toBe('1')

  const head = await checkoutCommit(
    { commit: next, timeout: MINUTE, token: null, url },
    join(directory, 'b'),
  )
  expect(head).toStrictEqual({ commit: next, tags: [] })
  await expect(git(join(directory, 'b'), 'tag', '--list')).resolves.toBe('')
  await expect(git(join(directory, 'b'), 'rev-list', '--count', 'HEAD')).resolves.toBe('1')
}, 60_000)

it('refuses anything but a full commit SHA', async () => {
  await expect(
    checkoutCommit(
      { commit: 'main', timeout: MINUTE, token: null, url: 'file:///nowhere' },
      join(directory, 'c'),
    ),
  ).rejects.toThrow('main is not a full commit SHA.')
})

/** The command lines of this user's processes that mention `text`. */
async function processesWith(text: string): Promise<string[]> {
  const pids = (await readdir('/proc')).filter((entry) => PID.test(entry))
  const lines = await Promise.all(
    pids.map(async (pid) => await readFile(`/proc/${pid}/cmdline`, 'utf8').catch(() => '')),
  )
  return lines.filter((line) => line.includes(text)).map((line) => line.replaceAll('\0', ' '))
}

it.each([
  { stop: 'cancellation', reason: 'the refresh was cancelled' },
  { stop: 'its limit', reason: /the checkout exceeded its [\d.]+-minute limit/u },
])(
  'stops a checkout stalled on the network at $stop, with its helpers and directory',
  async ({ stop, reason }) => {
    // A remote that accepts the connection and never answers, as a stalled network does.
    const sockets = new Set<Socket>()
    const server = createServer((socket) => {
      sockets.add(socket)
    })
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve)
    })
    const address = server.address()
    const port = typeof address === 'object' && address !== null ? address.port : 0
    const url = `http://127.0.0.1:${String(port)}/stalled.git`
    const checkout = join(directory, 'stalled')
    const controller = new AbortController()
    if (stop === 'cancellation') {
      server.once('connection', () => {
        controller.abort()
      })
    }
    try {
      const started = Date.now()
      await expect(
        checkoutCommit(
          {
            commit: '0'.repeat(40),
            signal: controller.signal,
            timeout: stop === 'cancellation' ? MINUTE : 2000,
            token: null,
            url,
          },
          checkout,
        ),
      ).rejects.toThrow(reason)
      expect(Date.now() - started).toBeLessThan(PROMPT)
      await expect(processesWith(url)).resolves.toStrictEqual([])
      await expect(access(checkout)).rejects.toThrow('ENOENT')
    } finally {
      for (const socket of sockets) {
        socket.destroy()
      }
      server.close()
    }
  },
  MINUTE,
)

interface SmartGitServer {
  readonly url: string
  readonly bytesTransferred: () => number
  readonly resetBytes: () => void
  readonly setDenyAccess: (deny: boolean) => void
  readonly close: () => Promise<void>
}

async function startSmartGitServer(repoDir: string): Promise<SmartGitServer> {
  let transferred = 0
  let denyAccess = false
  const sockets = new Set<Socket>()
  const server = createHttpServer((request: IncomingMessage, response: ServerResponse) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1')
    if (denyAccess) {
      response.writeHead(401, { 'WWW-Authenticate': 'Basic realm="git"' })
      response.end('access denied')
      return
    }
    if (request.method === 'GET' && url.pathname === '/repo.git/info/refs') {
      const service = url.searchParams.get('service')
      if (service !== 'git-upload-pack') {
        response.writeHead(403)
        response.end()
        return
      }
      const child = spawn('git', ['upload-pack', '--stateless-rpc', '--advertise-refs', repoDir], {
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const chunks: Buffer[] = []
      child.stdout.on('data', (chunk: Buffer) => {
        chunks.push(chunk)
      })
      child.once('close', (code) => {
        if (code !== 0) {
          response.writeHead(500)
          response.end()
          return
        }
        const header = '# service=git-upload-pack\n'
        const pkt = `${(header.length + 4).toString(16).padStart(4, '0')}${header}0000`
        const body = Buffer.concat([Buffer.from(pkt, 'utf8'), ...chunks])
        response.writeHead(200, {
          'Content-Type': 'application/x-git-upload-pack-advertisement',
        })
        response.end(body)
      })
      return
    }
    if (request.method === 'POST' && url.pathname === '/repo.git/git-upload-pack') {
      const child = spawn('git', ['upload-pack', '--stateless-rpc', repoDir], {
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      request.pipe(child.stdin)
      response.writeHead(200, { 'Content-Type': 'application/x-git-upload-pack-result' })
      child.stdout.on('data', (chunk: Buffer) => {
        transferred += chunk.length
        response.write(chunk)
      })
      child.stdout.once('end', () => {
        response.end()
      })
      response.once('close', () => {
        if (!response.writableEnded && !child.killed) {
          child.kill('SIGTERM')
        }
      })
      return
    }
    response.writeHead(404)
    response.end()
  })
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.once('close', () => {
      sockets.delete(socket)
    })
  })
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  const port = typeof address === 'object' && address !== null ? address.port : 0
  return {
    bytesTransferred: () => transferred,
    close: async () => {
      for (const socket of sockets) {
        socket.destroy()
      }
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve()
        })
      })
    },
    resetBytes: () => {
      transferred = 0
    },
    setDenyAccess: (deny) => {
      denyAccess = deny
    },
    url: `http://127.0.0.1:${String(port)}/repo.git`,
  }
}

it('reuses objects across successive commits via private bare cache, handles annotated and moved tags, preserves access checks, and keeps refs and tokens out of config and checkout', async () => {
  const source = join(directory, 'source')
  const cacheDirectory = join(directory, 'cache')
  await createFixtureRepository(source)
  // Add ~300 KiB of incompressible data so object reuse is clearly measurable in transferred bytes.
  await Promise.all(
    Array.from({ length: 15 }, async (_, index) => {
      await writeFile(join(source, `blob-${index}.bin`), randomBytes(20 * 1024))
    }),
  )
  await git(source, 'add', '.')
  await git(source, 'commit', '--quiet', '-m', 'add payload blobs')
  const commit1 = await git(source, 'rev-parse', 'HEAD')
  await git(source, 'tag', '-a', 'v1.0.0', '-m', 'annotated v1', commit1)
  await git(source, 'tag', 'light-1', commit1)

  const commit2 = await commitFile(source, 'note.txt', 'second commit\n')
  // Move annotated tag v1.0.0 from commit1 to commit2 to verify moved tags update cleanly.
  await git(source, 'tag', '-f', '-a', 'v1.0.0', '-m', 'moved annotated v1', commit2)

  // Allow fetching arbitrary commits over smart HTTP as GitHub does.
  await git(source, 'config', 'uploadpack.allowAnySHA1InWant', 'true')

  const remote = await startSmartGitServer(source)
  const secretToken = 'ghs_super_secret_token_value'
  try {
    const firstDir = join(directory, 'co-1')
    const first = await checkoutCommit(
      {
        cacheDirectory,
        commit: commit1,
        repository: 'Visorian/bomscan',
        timeout: MINUTE,
        token: secretToken,
        url: remote.url,
      },
      firstDir,
    )
    const firstBytes = remote.bytesTransferred()
    expect(first).toStrictEqual({ commit: commit1, tags: ['light-1'] })
    await expect(git(firstDir, 'rev-list', '--count', 'HEAD')).resolves.toBe('1')
    await expect(git(firstDir, 'show-ref')).resolves.toBe(`${commit1} refs/tags/light-1`)

    // Second commit changes only one small file; bare cache negotiation avoids re-downloading blobs.
    remote.resetBytes()
    const secondDir = join(directory, 'co-2')
    const second = await checkoutCommit(
      {
        cacheDirectory,
        commit: commit2,
        repository: 'Visorian/bomscan',
        timeout: MINUTE,
        token: secretToken,
        url: remote.url,
      },
      secondDir,
    )
    const secondBytes = remote.bytesTransferred()
    expect(second).toStrictEqual({ commit: commit2, tags: ['v1.0.0'] })
    expect(firstBytes).toBeGreaterThan(200_000)
    expect(secondBytes).toBeLessThan(20_000)
    await expect(git(secondDir, 'rev-list', '--count', 'HEAD')).resolves.toBe('1')
    await expect(git(secondDir, 'describe', '--tags', '--exact-match')).resolves.toBe('v1.0.0')
    await expect(git(secondDir, 'cat-file', '-t', 'refs/tags/v1.0.0')).resolves.toBe('tag')
    const checkoutRefs = await git(secondDir, 'show-ref')
    expect(checkoutRefs).not.toContain('refs/bomscan/')
    expect(checkoutRefs).not.toContain('light-1')
    // FETCH_HEAD must not exist so private bare-cache paths and internal refs never leak.
    await expect(access(join(secondDir, '.git', 'FETCH_HEAD'))).rejects.toThrow('ENOENT')

    // Neither the bare cache config nor the checkout config may contain any token.
    const bare = bareCachePath(cacheDirectory, remote.url, 'Visorian/bomscan')
    const bareConfig = await readFile(join(bare, 'config'), 'utf8')
    const checkoutConfig = await readFile(join(secondDir, '.git', 'config'), 'utf8')
    expect(bareConfig).not.toContain(secretToken)
    expect(bareConfig).not.toContain('extraheader')
    expect(checkoutConfig).not.toContain(secretToken)
    expect(checkoutConfig).not.toContain('extraheader')

    // Even when commit2 is already cached in the bare repo, remote access denial must still fail.
    remote.setDenyAccess(true)
    const deniedDir = join(directory, 'co-denied')
    await expect(
      checkoutCommit(
        {
          cacheDirectory,
          commit: commit2,
          repository: 'Visorian/bomscan',
          timeout: MINUTE,
          token: secretToken,
          url: remote.url,
        },
        deniedDir,
      ),
    ).rejects.toThrow(GIT_FAILED)
    await expect(access(deniedDir)).rejects.toThrow('ENOENT')
  } finally {
    await remote.close()
  }
}, 60_000)

it(
  'stops a stalled sibling git process and removes the checkout when parallel tag discovery fails',
  async () => {
    const source = join(directory, 'source-parallel')
    const cacheDirectory = join(directory, 'cache-parallel')
    const commit = await createFixtureRepository(source)
    await git(source, 'config', 'uploadpack.allowAnySHA1InWant', 'true')
    // Hold upload-pack open while failing ls-remote, forcing parallel cancellation of fetch.
    let infoRefCalls = 0
    const server = createHttpServer((request, response) => {
      const url = new URL(request.url ?? '/', 'http://127.0.0.1')
      if (request.method === 'GET' && url.pathname === '/repo.git/info/refs') {
        infoRefCalls += 1
        // Let one client proceed to stalled POST while the other fails immediately.
        if (infoRefCalls === 2) {
          response.writeHead(500)
          response.end('simulated ls-remote failure')
          return
        }
        const child = spawn('git', ['upload-pack', '--stateless-rpc', '--advertise-refs', source], {
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        const chunks: Buffer[] = []
        child.stdout.on('data', (chunk: Buffer) => {
          chunks.push(chunk)
        })
        child.once('close', () => {
          const header = '# service=git-upload-pack\n'
          const pkt = `${(header.length + 4).toString(16).padStart(4, '0')}${header}0000`
          response.writeHead(200, {
            'Content-Type': 'application/x-git-upload-pack-advertisement',
          })
          response.end(Buffer.concat([Buffer.from(pkt, 'utf8'), ...chunks]))
        })
      }
      // Hold any POST open indefinitely until client terminates its git helper.
    })
    const sockets = new Set<Socket>()
    server.on('connection', (socket) => {
      sockets.add(socket)
      socket.once('close', () => {
        sockets.delete(socket)
      })
    })
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve)
    })
    const address = server.address()
    const port = typeof address === 'object' && address !== null ? address.port : 0
    const url = `http://127.0.0.1:${String(port)}/repo.git`
    const checkout = join(directory, 'parallel-failed')
    try {
      const started = Date.now()
      await expect(
        checkoutCommit(
          {
            cacheDirectory,
            commit,
            repository: 'Visorian/bomscan',
            timeout: MINUTE,
            token: null,
            url,
          },
          checkout,
        ),
      ).rejects.toThrow(GIT_FAILED)
      expect(Date.now() - started).toBeLessThan(PROMPT)
      await expect(processesWith(url)).resolves.toStrictEqual([])
      await expect(access(checkout)).rejects.toThrow('ENOENT')
    } finally {
      for (const socket of sockets) {
        socket.destroy()
      }
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve()
        })
      })
    }
  },
  MINUTE,
)

it('serializes bare-cache access with kernel flock and recovers immediately after a holder is SIGKILLed', async () => {
  const source = join(directory, 'source-flock')
  const cacheDirectory = join(directory, 'cache-flock')
  const commit = await createFixtureRepository(source)
  const url = `file://${source}`
  const bare = bareCachePath(cacheDirectory, url, 'Visorian/bomscan')
  const lockFile = `${bare}.lock`

  // First checkout creates the cache and lockfile.
  await checkoutCommit(
    { cacheDirectory, commit, repository: 'Visorian/bomscan', timeout: MINUTE, token: null, url },
    join(directory, 'co-initial'),
  )
  // A leftover empty lockfile (with no live holder) never blocks subsequent checkouts.
  await writeFile(lockFile, '')
  await checkoutCommit(
    { cacheDirectory, commit, repository: 'Visorian/bomscan', timeout: MINUTE, token: null, url },
    join(directory, 'co-empty-lock'),
  )

  // Hold the kernel flock in an external process group, verify a concurrent checkout waits, then
  // SIGKILL the holder process group and verify checkout proceeds immediately.
  const holder = spawn(
    'flock',
    ['--exclusive', lockFile, 'sh', '-c', String.raw`printf "held\n"; exec sleep 15`],
    {
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  const killHolder = (): void => {
    if (holder.pid === undefined) {
      return
    }
    try {
      process.kill(-holder.pid, 'SIGKILL')
    } catch {
      // External holder already exited.
    }
  }
  try {
    await new Promise<void>((resolve, reject) => {
      let out = ''
      holder.stdout.on('data', (chunk: Buffer) => {
        out += chunk.toString('utf8')
        if (out.includes('held\n')) {
          resolve()
        }
      })
      holder.once('error', reject)
      holder.once('close', (code) => {
        reject(new Error(`lock holder exited early with ${String(code)}`))
      })
    })

    // While held, a short-timeout checkout stops cleanly without leaving a checkout directory.
    const blockedDir = join(directory, 'co-blocked')
    await expect(
      checkoutCommit(
        { cacheDirectory, commit, repository: 'Visorian/bomscan', timeout: 250, token: null, url },
        blockedDir,
      ),
    ).rejects.toThrow('git cache lock was stopped')
    await expect(access(blockedDir)).rejects.toThrow('ENOENT')

    // Start a waiting checkout, then SIGKILL the external holder; the kernel releases flock at once.
    const waitingDir = join(directory, 'co-recovered')
    const waiting = checkoutCommit(
      { cacheDirectory, commit, repository: 'Visorian/bomscan', timeout: MINUTE, token: null, url },
      waitingDir,
    )
    killHolder()
    const result = await waiting
    expect(result.commit).toBe(commit)
  } finally {
    killHolder()
  }
}, 60_000)

it('drops tags that moved to a different commit between ls-remote and tag fetch', async () => {
  const source = join(directory, 'source-moved-tag')
  const cacheDirectory = join(directory, 'cache-moved-tag')
  const commit1 = await createFixtureRepository(source)
  await git(source, 'tag', '-a', 'v-race', '-m', 'initially at commit1', commit1)
  const commit2 = await commitFile(source, 'changed.txt', 'second\n')
  await git(source, 'config', 'uploadpack.allowAnySHA1InWant', 'true')

  // Smart HTTP server that moves `v-race` from commit1 -> commit2 right before the tag fetch.
  let infoRefCalls = 0
  const sockets = new Set<Socket>()
  const server = createHttpServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1')
    const handle = async (): Promise<void> => {
      if (request.method === 'GET' && url.pathname === '/repo.git/info/refs') {
        infoRefCalls += 1
        // Calls 1 & 2 are the parallel commit fetch + ls-remote; call 3 is the follow-up tag fetch.
        if (infoRefCalls === 3) {
          await git(source, 'tag', '-f', '-a', 'v-race', '-m', 'moved to commit2', commit2)
        }
        const child = spawn('git', ['upload-pack', '--stateless-rpc', '--advertise-refs', source], {
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        const chunks: Buffer[] = []
        child.stdout.on('data', (chunk: Buffer) => {
          chunks.push(chunk)
        })
        child.once('close', () => {
          const header = '# service=git-upload-pack\n'
          const pkt = `${(header.length + 4).toString(16).padStart(4, '0')}${header}0000`
          response.writeHead(200, {
            'Content-Type': 'application/x-git-upload-pack-advertisement',
          })
          response.end(Buffer.concat([Buffer.from(pkt, 'utf8'), ...chunks]))
        })
        return
      }
      if (request.method === 'POST' && url.pathname === '/repo.git/git-upload-pack') {
        const child = spawn('git', ['upload-pack', '--stateless-rpc', source], {
          stdio: ['pipe', 'pipe', 'pipe'],
        })
        request.pipe(child.stdin)
        response.writeHead(200, { 'Content-Type': 'application/x-git-upload-pack-result' })
        child.stdout.on('data', (chunk: Buffer) => {
          response.write(chunk)
        })
        child.stdout.once('end', () => {
          response.end()
        })
        response.once('close', () => {
          if (!response.writableEnded && !child.killed) {
            child.kill('SIGTERM')
          }
        })
        return
      }
      response.writeHead(404)
      response.end()
    }
    void handle()
  })
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.once('close', () => {
      sockets.delete(socket)
    })
  })
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  const port = typeof address === 'object' && address !== null ? address.port : 0
  const url = `http://127.0.0.1:${String(port)}/repo.git`
  try {
    const out = join(directory, 'co-raced-tag')
    const checked = await checkoutCommit(
      {
        cacheDirectory,
        commit: commit1,
        repository: 'Visorian/bomscan',
        timeout: MINUTE,
        token: null,
        url,
      },
      out,
    )
    expect(checked.commit).toBe(commit1)
    // TAG stayed at commit1, while v-race moved to commit2 mid-checkout and must be dropped.
    expect(checked.tags).toStrictEqual([TAG])
    const refs = await git(out, 'show-ref')
    expect(refs).not.toContain('v-race')
    expect(refs).toContain(`refs/tags/${TAG}`)
    await expect(access(join(out, '.git', 'FETCH_HEAD'))).rejects.toThrow('ENOENT')
  } finally {
    for (const socket of sockets) {
      socket.destroy()
    }
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve()
      })
    })
  }
}, 60_000)

it(
  'keeps bare-cache flock held while a detached Git writer outlives a SIGKILLed server process',
  async () => {
    const source = join(directory, 'source-crash')
    const cacheDirectory = join(directory, 'cache-crash')
    const commit = await createFixtureRepository(source)
    await git(source, 'config', 'uploadpack.allowAnySHA1InWant', 'true')

    let uploadPackReached: (() => void) | undefined
    const uploadPackStarted = new Promise<void>((resolve) => {
      uploadPackReached = resolve
    })
    const sockets = new Set<Socket>()
    const server = createHttpServer((request, response) => {
      const url = new URL(request.url ?? '/', 'http://127.0.0.1')
      if (request.method === 'GET' && url.pathname === '/repo.git/info/refs') {
        const child = spawn('git', ['upload-pack', '--stateless-rpc', '--advertise-refs', source], {
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        const chunks: Buffer[] = []
        child.stdout.on('data', (chunk: Buffer) => {
          chunks.push(chunk)
        })
        child.once('close', () => {
          const header = '# service=git-upload-pack\n'
          const pkt = `${(header.length + 4).toString(16).padStart(4, '0')}${header}0000`
          response.writeHead(200, {
            'Content-Type': 'application/x-git-upload-pack-advertisement',
          })
          response.end(Buffer.concat([Buffer.from(pkt, 'utf8'), ...chunks]))
        })
        return
      }
      if (request.method === 'POST' && url.pathname === '/repo.git/git-upload-pack') {
        // Hold POST open so detached git fetch stays alive after we SIGKILL the server child.
        uploadPackReached?.()
        return
      }
      response.writeHead(404)
      response.end()
    })
    server.on('connection', (socket) => {
      sockets.add(socket)
      socket.once('close', () => {
        sockets.delete(socket)
      })
    })
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve)
    })
    const address = server.address()
    const port = typeof address === 'object' && address !== null ? address.port : 0
    const url = `http://127.0.0.1:${String(port)}/repo.git`
    const bare = bareCachePath(cacheDirectory, url, 'Visorian/bomscan')
    const lockFile = `${bare}.lock`

    const moduleUrl = new URL('build-context.ts', import.meta.url).href
    const script = `import { checkoutCommit } from ${JSON.stringify(moduleUrl)}; await checkoutCommit({ cacheDirectory: ${JSON.stringify(cacheDirectory)}, commit: ${JSON.stringify(commit)}, repository: 'Visorian/bomscan', timeout: 60000, token: null, url: ${JSON.stringify(url)} }, ${JSON.stringify(join(directory, 'co-crashed'))});`
    const runner = spawn('bun', ['-e', script], { stdio: 'ignore' })
    const runnerClosed = new Promise<void>((resolve) => {
      runner.once('close', () => {
        resolve()
      })
    })
    const probeLock = async (): Promise<number | null> =>
      await new Promise<number | null>((resolve) => {
        spawn('flock', ['--nonblock', '--exclusive', lockFile, 'true']).once('close', resolve)
      })
    try {
      await uploadPackStarted
      // SIGKILL only the server child; its detached git fetch still holds the inherited lock fd.
      runner.kill('SIGKILL')
      await runnerClosed

      await expect(processesWith(url)).resolves.not.toStrictEqual([])
      await expect(probeLock()).resolves.toBe(1)

      // Tear down the stalled HTTP sockets so the orphaned git fetch exits cleanly.
      for (const socket of sockets) {
        socket.destroy()
      }
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve()
        })
      })
      const deadline = Date.now() + PROMPT
      const waitForExit = async (): Promise<void> => {
        if ((await processesWith(url)).length === 0) {
          return
        }
        if (Date.now() > deadline) {
          throw new Error('orphaned git fetch did not exit after server socket close')
        }
        await new Promise<void>((resolve) => {
          setTimeout(resolve, 25)
        })
        await waitForExit()
      }
      await waitForExit()

      // Once the last Git writer exited, the kernel released flock immediately.
      await expect(probeLock()).resolves.toBe(0)
    } finally {
      if (!runner.killed) {
        runner.kill('SIGKILL')
      }
      for (const socket of sockets) {
        socket.destroy()
      }
      server.close()
    }
  },
  MINUTE,
)
