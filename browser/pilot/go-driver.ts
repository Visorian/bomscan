import { fields, parse, string } from '../../shared/json.ts'
import { file, mount, resolvePath } from './go-fs.ts'
import type { FileData } from './go-fs.ts'
import { readOrigin } from './go-origin.ts'
import { packageFlags } from './go-sdk.ts'
import type { GoBuildSettings } from './go-sdk.ts'
import { runTool } from './go-tool.ts'
import { mainPackage } from './target.ts'

// The SDK's wasm_exec.js creates these globals before goTrace is invoked.
declare const fs: unknown
declare const path: unknown
declare const process: { cwd: () => string }

async function sdk(files: Map<string, Uint8Array>, directory: string) {
  const response = await fetch(`${directory}std.json.gz`)
  if (!response.ok || !response.body) {
    throw new Error('Cannot read the Go standard library.')
  }
  const text = await new Response(response.body.pipeThrough(new DecompressionStream('gzip'))).text()
  for (const [name, encoded] of fields(parse(text))) {
    files.set(
      name,
      Uint8Array.from(atob(string(encoded)), (c) => c.codePointAt(0) ?? 0),
    )
  }
}

/** Run Go's planner in an isolated virtual filesystem. Never execute the printed shell instructions. */
export async function goTrace(
  files: Map<string, Uint8Array>,
  entry: string,
  requireSingle: boolean,
  log: (message: string) => void,
  { directory, revision, selection, scanOnly }: GoBuildSettings,
): Promise<{ output: string; downloaded: boolean }> {
  const metadata = scanOnly === true ? selection : undefined
  log('Loading Go and the standard library')
  const [module] = await Promise.all([
    WebAssembly.compileStreaming(fetch(`${directory}go.wasm`)),
    sdk(files, directory),
  ])
  const disk = new Map<string, FileData>()
  for (const [name, data] of files) {
    disk.set(name, file(data))
  }
  // cmd/go stats the tools before printing commands. Workers load the actual
  // Wasm modules later, after the dependency graph has been resolved.
  for (const tool of ['asm', 'compile', 'link', 'pack', 'buildid']) {
    disk.set(`/g/pkg/tool/js_wasm/${tool}`, file(new Uint8Array()))
  }
  const decoder = new TextDecoder()
  const stdout = new TextDecoder()
  let listing = ''
  let trace = ''
  const saved = { fs, path, process }
  mount(disk, resolvePath, (bytes, fd) => {
    if (metadata && fd === 1) {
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
      const entries = await readOrigin(url, hash, subdir, log)
      log(`Preparing ${source} for Go checksum verification`)
      return entries
    },
    process: { ...process, cwd: () => '/s' },
  })
  const flags = packageFlags(selection ?? [], files.has('/s/vendor/modules.txt'))
  const vendor = flags.includes('-mod=vendor')
  const env = {
    ...(revision
      ? {
          BOMSCAN_GIT_REVISION: revision.sha,
          BOMSCAN_GIT_TIME: revision.time,
          BOMSCAN_GIT_TAG: revision.tag,
          BOMSCAN_GIT_MODIFIED: String(revision.modified),
        }
      : {}),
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
  const argv = [
    'go',
    'build',
    '-n',
    '-a',
    '-p=1',
    '-buildvcs=false',
    '-trimpath',
    '-gcflags=all=-N -l -dwarf=false',
    '-ldflags=-s -w -buildid=',
    ...flags,
    '--',
  ]
  function result(output: string) {
    const downloads = disk.get('/modules/cache/download')?.entries
    return { output, downloaded: (downloads?.size ?? 0) > 0 }
  }
  try {
    if (metadata) {
      log('Resolving the Go dependency graph for native Bomscan build information')
      const status = await runTool(module, ['go', ...metadata], env)
      if (status !== 0) {
        throw new Error(trace.trim() || 'Could not resolve Go dependencies.')
      }
      return result(listing + stdout.decode())
    }
    let target = entry
    if (!target) {
      log('Finding Go commands for Linux amd64')
      const list = [
        'go',
        'list',
        '-e',
        '-find',
        '-buildvcs=false',
        ...flags,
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
      target = mainPackage(trace, requireSingle)
      trace = ''
    }
    log(`Planning go build ${target} for Linux amd64`)
    log(vendor ? 'Resolving vendored packages' : 'Resolving Go modules')
    const status = await runTool(module, [...argv, target], env)
    trace += decoder.decode()
    if (status !== 0) {
      throw new Error(trace.trim() || 'Could not resolve Go dependencies.')
    }
    for (const [name, data] of disk) {
      if (name.startsWith('/modules/') && !name.startsWith('/modules/cache/') && !data.entries) {
        files.set(name, data.data.subarray(0, data.size))
      }
    }
    return result(trace)
  } finally {
    Object.assign(globalThis, saved)
    Reflect.deleteProperty(globalThis, 'bomscanReadOrigin')
  }
}
