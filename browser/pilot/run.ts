import { array, fields, parse } from '../../shared/json.ts'
import { compileGo } from './go-build.ts'
import { goTrace } from './go-driver.ts'
import { jobsFor } from './go-plan.ts'
import { buildJS } from './javascript.ts'
import { hasProjectBuild, projectBuild } from './project-script.ts'
import { checkout } from './repository.ts'
import type { BuildRequest } from './repository.ts'
import { targetFor } from './target.ts'

declare function postMessage(message: BuildMessage): void
declare class Go {
  readonly importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

export type BuildMessage =
  | { log: string }
  | { error: string }
  | { artifact: File; sbom: File; components: number; sha: string; scope: string; images: string[] }

function log(message: string): void {
  postMessage({ log: message })
}

/** Only the build worker sees the Go bridge. Each call releases its Wasm heap on exit. */
async function helper(
  module: WebAssembly.Module,
  operation: 'recipe' | 'tar' | 'executable',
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

async function goBuild(sources: ReadonlyMap<string, Uint8Array>, entry: string) {
  const files = new Map<string, Uint8Array>()
  for (const [path, bytes] of sources) {
    files.set(`/s/${path}`, bytes)
  }
  const trace = await goTrace(files, entry, log)
  const jobs = jobsFor(trace, files)
  // Large Go modules can contain hundreds of megabytes for other targets.
  // Leave only compiler inputs reachable while workers allocate their heaps.
  const used = new Set(jobs.flatMap((job) => job.files))
  for (const [path, bytes] of files) {
    if (!used.has(path)) {
      files.delete(path)
    } else if (bytes.byteLength !== bytes.buffer.byteLength) {
      files.set(path, bytes.slice())
    }
  }
  log(`Prepared ${String(jobs.length)} jobs in the browser`)
  return await compileGo(jobs, files, log)
}

async function run(request: BuildRequest): Promise<void> {
  const { files, executables, name, sha } = await checkout(request, log)
  await import(new URL('wasm_exec.js', location.href).href)
  const module = await WebAssembly.compileStreaming(fetch('./pilot.wasm'))
  const dockerfile = files.get('Dockerfile')
  let recipe: Uint8Array | undefined
  if (dockerfile) {
    try {
      recipe = await helper(module, 'recipe', dockerfile)
    } catch (error) {
      log(
        `Could not infer a target from the Dockerfile. ${error instanceof Error ? error.message : String(error)}`,
      )
    }
  }
  const target = targetFor(files, request.entry, recipe)
  if (target.images.length > 0) {
    log(`Dockerfile bases excluded from this source build: ${target.images.join(', ')}`)
  }
  const go = target.language === 'Go'
  // An explicit source entry bypasses project scripts. For mixed projects,
  // let the build create assets before Go resolves its embed directives.
  const generated =
    !request.entry && hasProjectBuild(files, target.script)
      ? await projectBuild(files, executables, go, target.script ?? 'build', log)
      : undefined
  if (generated instanceof Map) {
    for (const [path, bytes] of generated) {
      files.set(path, bytes)
    }
  } else if (go && files.has('package.json')) {
    log('Using checked-in assets only. No frontend script ran. Generated UI files may be missing.')
  }
  let data: Uint8Array<ArrayBuffer>
  let scope: string
  if (go) {
    data = await goBuild(files, target.entry)
    scope = 'Scanned the Linux executable.'
    if (files.has('package.json') && !generated) {
      scope += ' No frontend build script ran.'
    }
  } else if (generated instanceof Uint8Array) {
    data = generated
    scope =
      'Scanned the exported files from the build script. The export skips hidden paths, symlinks and node_modules.'
  } else {
    data = await buildJS(files, target.entry, log)
    scope = 'Scanned the selected bundles only. No project build script ran.'
  }
  const filename = go ? name : `${name}.tar`
  const artifact = new File([data], filename, { type: 'application/octet-stream' })
  log(`Scanning ${filename} with Bomscan`)
  const json = await helper(module, go ? 'executable' : 'tar', data, filename)
  const components = array(fields(parse(new TextDecoder().decode(json))).get('components')).length
  const sbom = new File([json], `${name}.cdx.json`, { type: 'application/json' })
  postMessage({ artifact, components, sbom, sha, scope, images: target.images })
}

async function start(request: BuildRequest): Promise<void> {
  try {
    await run(request)
  } catch (error) {
    postMessage({ error: error instanceof Error ? error.message : String(error) })
  }
}

globalThis.addEventListener(
  'message',
  (event: MessageEvent<BuildRequest>) => {
    void start(event.data)
  },
  { once: true },
)
