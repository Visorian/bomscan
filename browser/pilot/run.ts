import { createKernel, MemoryFs } from 'unkernel/web'

import { array, fields, parse, string } from '../../shared/json.ts'
import { compileGo } from './go-build.ts'
import type { Job } from './go-build.ts'
import { download, loadArchive, mailpitUI, sources, vendors } from './inputs.ts'
import { umamiScript, umamiTools } from './umami.ts'

declare function postMessage(message: BuildMessage): void
declare class Go {
  readonly importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

export type Project = keyof typeof sources
export type BuildMessage =
  | { log: string }
  | { error: string }
  | { artifact: File; sbom: File; components: number }

function log(message: string): void {
  postMessage({ log: message })
}

/** Only the build worker sees the Go bridge. Each call releases its Wasm heap on exit. */
async function helper(
  module: WebAssembly.Module,
  operation: 'decompress' | 'tar' | 'executable',
  buildInput: Uint8Array,
  artifact = '',
): Promise<Uint8Array<ArrayBuffer>> {
  const go = new Go()
  let output: Uint8Array<ArrayBuffer> | undefined
  let failure = ''
  Object.assign(globalThis, {
    artifact,
    buildInput,
    finish: (bytes: Uint8Array<ArrayBuffer>, error: string) => {
      output = bytes
      failure = error
    },
    operation,
  })
  try {
    await go.run(await WebAssembly.instantiate(module, go.importObject))
    if (failure || !output) {
      throw new Error(failure || 'The Wasm helper stopped without a result.')
    }
    return output
  } finally {
    Object.assign(globalThis, { buildInput: null, finish: null })
  }
}

type Decompress = (data: Uint8Array<ArrayBuffer>) => Promise<Uint8Array>

async function umami(decompress: Decompress): Promise<Uint8Array<ArrayBuffer>> {
  const inputs = new MemoryFs()
  await Promise.all(
    umamiTools.map(async (tool) => {
      inputs.writeFile(tool.name, await download(tool))
    }),
  )
  const src = new MemoryFs()
  for (const [path, file] of await loadArchive(sources.umami, decompress)) {
    src.writeFile(path, file.data, { mode: file.executable ? 0o755 : 0o644 })
  }
  log('Mounting source and tools in the offline Linux guest')
  // This whole build runs in a dedicated worker. No distro, network or persistent guest disk.
  const vm = await createKernel({
    kernel: new URL('unkernel.wasm', location.href).href,
    memoryMiB: 1024,
    mounts: {
      '/inputs': { fs: inputs, readOnly: true },
      '/source': { fs: src, readOnly: true },
    },
  })
  try {
    log('Copying the source tree to guest memory')
    const copy = await vm.exec('sh', ['-ec', 'mkdir -p /tmp/src && cp -R /source/. /tmp/src/'])
    if (copy.exitCode !== 0) {
      throw new Error(copy.stderr || 'Could not copy Umami source.')
    }
    log('Building tracker, recorder, API client and MCP bundles and compiling application modules')
    const build = await vm.exec('sh', ['-ec', umamiScript], { cwd: '/tmp/src' })
    if (build.exitCode !== 0) {
      throw new Error(build.stderr || 'The Umami compiler stopped.')
    }
    log(build.stdout.trim())
    const output = await vm.exec('tar', ['-cf', '-', 'public', 'packages', 'modules'], {
      cwd: '/tmp/output',
      encoding: 'buffer',
    })
    if (output.exitCode !== 0 || output.stdout.length === 0) {
      throw new Error('Could not package Umami’s JavaScript output.')
    }
    return output.stdout.slice()
  } finally {
    await vm.stop()
  }
}

async function goBuild(project: keyof typeof vendors, decompress: Decompress) {
  const files = new Map<string, Uint8Array>()
  async function add(prefix: string, pin: typeof mailpitUI): Promise<void> {
    for (const [name, file] of await loadArchive(pin, decompress)) {
      // Each compiler receives just the files it reads, never the entire NAR.
      files.set(prefix + name, file.data.slice())
    }
  }
  await add('/s/', sources[project])
  await add('/s/vendor/', vendors[project])
  if (project === 'mailpit') {
    await add('/s/server/ui/dist/', mailpitUI)
  }
  log('Loading Go standard library sources and build instructions')
  const std = await fetch('./std.json.gz')
  if (!std.ok || !std.body) {
    throw new Error('Cannot read the Go standard library.')
  }
  const data = await new Response(std.body.pipeThrough(new DecompressionStream('gzip'))).text()
  for (const [path, encoded] of fields(parse(data))) {
    files.set(
      path,
      Uint8Array.from(atob(string(encoded)), (c) => c.codePointAt(0) ?? 0),
    )
  }
  const response = await fetch(`./${project}.json`)
  if (!response.ok) {
    throw new Error('Cannot load Go build instructions.')
  }
  // These instructions are generated alongside the tools by the same SDK.
  const jobs = array(parse(await response.text())).map((item): Job => {
    const job = fields(item)
    const inject = fields(job.get('inject'))
    return {
      args: array(job.get('args')).map((command) => {
        const [dir, argv] = array(command)
        return [string(dir), array(argv).map((arg) => string(arg))]
      }),
      files: array(job.get('files')).map((path) => string(path)),
      id: string(job.get('id')),
      inject: Object.fromEntries([...inject].map(([key, value]) => [key, string(value)])),
      pkg: string(job.get('pkg')),
    }
  })
  return await compileGo(jobs, files, log)
}

async function run(project: Project): Promise<void> {
  await import(new URL('wasm_exec.js', location.href).href)
  log('Fetching and verifying release sources and dependencies')
  const module = await WebAssembly.compileStreaming(fetch('./pilot.wasm'))
  const decompress: Decompress = async (data) => await helper(module, 'decompress', data)
  const data = project === 'umami' ? await umami(decompress) : await goBuild(project, decompress)
  const filename = project === 'umami' ? 'umami.tar' : project
  const artifact = new File([data], filename, { type: 'application/octet-stream' })
  log(`Scanning ${filename} with Bomscan`)
  const json = await helper(module, project === 'umami' ? 'tar' : 'executable', data, filename)
  const components = array(fields(parse(new TextDecoder().decode(json))).get('components')).length
  const sbom = new File([json], `${project}.cdx.json`, { type: 'application/json' })
  postMessage({ artifact, components, sbom })
}

async function start(project: Project): Promise<void> {
  try {
    await run(project)
  } catch (error) {
    postMessage({ error: error instanceof Error ? error.message : String(error) })
  }
}

globalThis.addEventListener(
  'message',
  (event: MessageEvent<Project>) => {
    void start(event.data)
  },
  { once: true },
)
