import { file, mount, resolvePath } from './go-fs.ts'
import type { FileData } from './go-fs.ts'
import { readOrigin } from './go-origin.ts'
import { runTool } from './go-tool.ts'
import type { BuildLog } from './messages.ts'
import { extractGzipTar } from './tar-manifests.ts'
import { mainPackage } from './target.ts'

// The SDK's wasm_exec.js creates these globals before goList is invoked.
declare const fs: unknown
declare const path: unknown
declare const process: { cwd: () => string }

export interface GoDriver {
  directory: string
  module: Promise<WebAssembly.Module>
  library: Promise<Map<string, Uint8Array>>
}

async function standardLibrary(directory: string) {
  const response = await fetch(`${directory}std.tar.gz`)
  if (!response.ok || !response.body) {
    throw new Error('Cannot read the Go standard library.')
  }
  // Stream regular files into the SDK without materializing a base64
  // encoding, a JSON string and a second copy of every source file.
  return await extractGzipTar(response.body, { filter: () => true })
}

export function loadDriver(directory: string): GoDriver {
  const module = WebAssembly.compileStreaming(fetch(`${directory}go.wasm`))
  const library = standardLibrary(directory)
  // A build that needs another driver or none never awaits these.
  void Promise.allSettled([module, library])
  return { directory, module, library }
}

// A Dockerfile supplies the exact query. For a missing prebuilt command or
// a standalone module, let this same SDK discover the Linux main package.
export async function goList(
  files: ReadonlyMap<string, Uint8Array>,
  driver: GoDriver,
  log: BuildLog,
  selection: string[] | { requireSingle: boolean; select: (entry: string) => Promise<string[]> },
): Promise<{ output: string; downloaded: boolean }> {
  log('Loading Go and the standard library', 35)
  const [module, library] = await Promise.all([driver.module, driver.library])
  const disk = new Map<string, FileData>()
  for (const [name, data] of library) {
    disk.set(`/g/${name}`, file(data))
  }
  for (const [name, data] of files) {
    disk.set(name, file(data))
  }
  const decoder = new TextDecoder()
  const stdout = new TextDecoder()
  let listing = ''
  let trace = ''
  const saved = { fs, path, process }
  mount(disk, resolvePath, (bytes, fd) => {
    if (fd === 1) {
      listing += stdout.decode(bytes, { stream: true })
      return
    }
    const chunk = decoder.decode(bytes, { stream: true })
    trace += chunk
    if (chunk.startsWith('go: downloading ')) {
      log(chunk.trim())
    }
  })
  Object.assign(globalThis, {
    async bomscanReadOrigin(url: string, hash: string, subdir: string) {
      const source = subdir ? `${url}/${subdir}` : url
      log(`Fetching module source from ${source} at ${hash.slice(0, 12)}`)
      try {
        const archive = `/tmp/${hash}-${encodeURIComponent(subdir)}.zip`
        disk.set(archive, file(await readOrigin(url, hash, subdir, log)))
        return archive
      } catch (error) {
        return error
      }
    },
    process: { ...process, cwd: () => '/s' },
  })
  const vendor =
    files.has('/s/vendor/modules.txt') &&
    !(Array.isArray(selection) && selection.includes('-mod=readonly'))
  const env = {
    GOMEMLIMIT: '128MiB',
    // An index of every file in each module only pays off on later runs.
    GODEBUG: 'goindex=0',
    HOME: '/home',
    GOMODCACHE: '/modules',
    GOCACHE: '/cache',
    GOENV: 'off',
    GOWORK: 'off',
    GOTOOLCHAIN: 'local',
    GOAUTH: 'off',
    GOPROXY: vendor ? 'off' : 'https://proxy.golang.org',
    GOVCS: '*:off',
    GOTELEMETRY: 'off',
  }
  try {
    let query: string[]
    if (Array.isArray(selection)) {
      query = selection
    } else {
      log('Finding Go commands for Linux amd64', 39)
      const list = [
        'go',
        'list',
        '-e',
        '-find',
        '-buildvcs=false',
        vendor ? '-mod=vendor' : '-mod=readonly',
        '-f',
        '{{if and (eq .Name "main") .GoFiles}}{{.Dir}}{{end}}',
        '.',
        './cmd/...',
      ]
      const status = await runTool(module, list, env)
      trace += decoder.decode()
      if (status !== 0) {
        throw new Error(trace.trim() || 'Could not list Go packages.')
      }
      query = await selection.select(
        mainPackage(listing + stdout.decode(), selection.requireSingle),
      )
      trace = ''
      listing = ''
    }
    log('Resolving the Go dependency graph for Linux amd64', 42)
    const status = await runTool(module, ['go', ...query], env)
    if (status !== 0) {
      throw new Error((trace + decoder.decode()).trim() || 'Could not resolve Go dependencies.')
    }
    const downloads = disk.get('/modules/cache/download')?.entries
    return { output: listing + stdout.decode(), downloaded: (downloads?.size ?? 0) > 0 }
  } finally {
    Object.assign(globalThis, saved)
    Reflect.deleteProperty(globalThis, 'bomscanReadOrigin')
  }
}
