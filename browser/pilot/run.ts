import { array, fields, parse, string } from '../../shared/json.ts'
import { compileGo } from './go-build.ts'
import { goTrace } from './go-driver.ts'
import { makeGoBuild } from './go-make.ts'
import { jobsFor } from './go-plan.ts'
import { checkoutVersion, inventorySDK, requestedSDK, selectSDK } from './go-sdk.ts'
import type { GoRevision } from './go-sdk.ts'
import { sha256 } from './inputs.ts'
import { buildJS, nextRoutes } from './javascript.ts'
import type { BuildMessage, Inventory } from './messages.ts'
import { pnpmVersion } from './pnpm-tool.ts'
import { hasProjectBuild, projectBuild } from './project-script.ts'
import { checkout, verifiedRelease } from './repository.ts'
import type { BuildRequest } from './repository.ts'
import { downloadRuntimeFiles } from './runtime-downloads.ts'
import { assembleRuntime } from './runtime.ts'
import { targetFor } from './target.ts'

declare function postMessage(message: BuildMessage): void
declare class Go {
  readonly importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

async function approve(url: string): Promise<boolean> {
  return await new Promise<boolean>((resolve) => {
    globalThis.addEventListener(
      'message',
      (event: MessageEvent<unknown>) => {
        resolve(event.data === url)
      },
      { once: true },
    )
    postMessage({ approval: url })
  })
}

function log(message: string): void {
  postMessage({ log: message })
}

/** Only the build worker sees the Go bridge. Each call releases its Wasm heap on exit. */
async function helper(
  module: WebAssembly.Module,
  operation: 'ignore' | 'recipe' | 'tar' | 'executable' | 'runtime' | 'go-list' | 'go-elf',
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

async function goBuild(
  module: WebAssembly.Module,
  sources: ReadonlyMap<string, Uint8Array>,
  target: ReturnType<typeof targetFor>,
  allowMetadata: boolean,
  revision?: GoRevision,
) {
  const plan = target.runtime
  const files = new Map<string, Uint8Array>()
  for (const [path, bytes] of sources) {
    if (
      !plan?.sourcePaths ||
      plan.sourcePaths.some((src) => path === src || path.startsWith(`${src}/`))
    ) {
      files.set(`/s/${path}`, bytes)
    }
  }
  const requested =
    plan?.inventoryOnly === true && plan.builder !== undefined
      ? await inventorySDK(plan.builder, log)
      : requestedSDK(sources, plan?.builder)
  const manifest = await fetch('./go-versions.json')
  if (!manifest.ok) {
    throw new Error('Cannot read the Go SDK manifest.')
  }
  const sdk = selectSDK(await manifest.json(), requested)
  if (sdk.missing) {
    log(
      `Go ${requested ?? ''} is unavailable. The standard library may differ from the project build.`,
    )
  }
  log(`Using Go ${sdk.version} for Linux amd64`)
  // When the native builder only needs build info, run the same go list
  // against the project and let the shared shim encode the scan input.
  const makefile = sources.get('Makefile')
  let selection: string[] | undefined
  if (plan?.workDir !== undefined) {
    const encode = new TextEncoder()
    const decoder = new TextDecoder()
    const args =
      plan.buildArgs ??
      (plan.makeTarget !== undefined && makefile
        ? makeGoBuild(
            decoder.decode(makefile),
            plan.makeTarget,
            plan.makeOutput,
            sources,
            plan.defaultMake,
          )
        : undefined)
    if (plan.makeTarget !== undefined && !args) {
      throw new Error(`Could not verify the Go command and output for make ${plan.makeTarget}.`)
    }
    if (args) {
      const command = await helper(module, 'go-list', encode.encode(JSON.stringify(args)))
      selection = array(parse(decoder.decode(command))).map((arg) => string(arg))
    }
    if (args && selection && allowMetadata) {
      const { output: listing, downloaded } = await goTrace(files, target.entry, true, log, {
        directory: sdk.directory,
        selection,
        scanOnly: true,
      })
      // The native shim inspects Git after go list. At the official image's
      // GOPATH root, downloaded modules are untracked files inside the checkout.
      const modified = revision?.modified === true || (plan.workDir === '/go' && downloaded)
      const metadata = JSON.stringify({
        args,
        goVersion: `go${sdk.version}`,
        goos: 'linux',
        goarch: 'amd64',
        goamd64: 'v1',
        cgoEnabled: '0',
        workDir: plan.workDir,
        stage: plan.builderStage ?? 0,
        command: plan.builderCommand ?? 0,
        ...(revision
          ? {
              mainVersion: revision.tag + (modified ? '+dirty' : ''),
              vcs: [
                { key: 'vcs', value: 'git' },
                { key: 'vcs.revision', value: revision.sha },
                { key: 'vcs.time', value: revision.time },
                { key: 'vcs.modified', value: String(modified) },
              ],
            }
          : {}),
      })
      const data = await helper(module, 'go-elf', encode.encode(listing), metadata)
      log('Generated scan-only Go build information. No runnable executable was compiled.')
      return { data, scanOnly: true }
    }
  }
  const { output: trace } = await goTrace(files, target.entry, target.runtime !== undefined, log, {
    directory: sdk.directory,
    ...(revision ? { revision } : {}),
    ...(selection ? { selection } : {}),
  })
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
  const data = await compileGo(
    jobs,
    files,
    log,
    sdk.directory,
    Number(sdk.version.slice(2, sdk.version.lastIndexOf('.'))),
  )
  return { data, scanOnly: false }
}

async function run(request: BuildRequest): Promise<void> {
  const { files, executables, name, sha, time } = await checkout(request, log)
  await import(new URL('wasm_exec.js', location.href).href)
  const module = await WebAssembly.compileStreaming(fetch('./pilot.wasm'))
  const dockerfile = files.get('Dockerfile')
  let recipe: Uint8Array | undefined
  let driver: ReadonlyMap<string, unknown> | undefined
  let moduleOutput = false
  let recipeFiles: Record<string, string> | undefined
  if (dockerfile) {
    log(`Dockerfile · sha256:${await sha256(dockerfile.slice())}`)
    try {
      recipe = await helper(module, 'recipe', dockerfile)
      const hints = fields(parse(new TextDecoder().decode(recipe)))
      moduleOutput = hints.has('moduleOutput') && !request.entry
      if (hints.has('goDriver') && !request.entry) {
        driver = fields(hints.get('goDriver'))
      }
    } catch (error) {
      log(
        `Could not infer a target from the Dockerfile. ${error instanceof Error ? error.message : String(error)}`,
      )
    }
  }
  let target = targetFor(files, request.entry, recipe)
  if (target.images.length > 0) {
    log(`Dockerfile bases: ${target.images.join(', ')}`)
  }
  // Local prebuilds see the checkout before Docker applies its ignore rules.
  // A builder that copies the checkout sees any excluded tracked files as deletions.
  let hasGit = target.runtime !== undefined && target.runtime.builder === undefined
  let modified = false
  if (
    driver ||
    moduleOutput ||
    target.runtime?.builder !== undefined ||
    target.runner ||
    target.runnerYarn
  ) {
    const ignore = files.get('Dockerfile.dockerignore') ?? files.get('.dockerignore')
    const omitted = ignore
      ? array(
          parse(
            new TextDecoder().decode(
              await helper(
                module,
                'ignore',
                ignore,
                JSON.stringify(['.git', '.git/HEAD', ...files.keys()]),
              ),
            ),
          ),
        ).map((path) => string(path))
      : []
    for (const path of omitted) {
      if (files.delete(path)) {
        executables.delete(path)
        modified = true
      }
    }
    if (modified) {
      log(`Excluded ${String(omitted.length)} paths using Docker ignore rules`)
    }
    if ((driver || moduleOutput) && dockerfile) {
      const mod = files.get('go.mod')
      if (!mod) {
        throw new Error('Missing go.mod in the Docker build context.')
      }
      const decoder = new TextDecoder()
      recipeFiles = { 'go.mod': decoder.decode(mod) }
      if (driver) {
        const source = string(driver.get('source'))
        const script = files.get(source)
        if (!script || files.has(string(driver.get('prebuilt')))) {
          throw new Error('Cannot select the Go build driver from the Docker build context.')
        }
        recipeFiles[source] = decoder.decode(script)
      }
      const resolved = await helper(
        module,
        'recipe',
        dockerfile,
        JSON.stringify({ files: recipeFiles }),
      )
      target = targetFor(files, request.entry, resolved)
      if (!target.runtime?.buildArgs) {
        throw new Error(
          moduleOutput
            ? 'The copied executable does not match the Go module name.'
            : 'Could not verify the Go driver package and build tags.',
        )
      }
    }
    hasGit =
      target.runtime?.context === true &&
      !omitted.includes('.git') &&
      !omitted.includes('.git/HEAD')
  }
  const go = target.language === 'Go'
  const routes = !go && !target.entry && nextRoutes(files).length > 0
  const runner = target.runner
  if (target.staticBase !== undefined && request.scripts === 'auto') {
    log('Reading the final Nginx package inventory. Skipping the static frontend build.')
    const { alpineInventory } = await import('./nginx.ts')
    const base = await alpineInventory(target.staticBase, name, log)
    postMessage({ outputs: [base], sha })
    return
  }
  if (target.staticAlpine && request.scripts === 'auto') {
    log('Reconstructing the final Alpine package inventory. Skipping the static frontend build.')
    const { staticAlpineFiles } = await import('./static-alpine.ts')
    const result = await staticAlpineFiles(target.staticAlpine, log)
    const scan = await inventory(result.bytes, `${name}.rootfs.tar`, result.scope, 'runtime')
    postMessage({ outputs: [scan], sha })
    return
  }
  // An independent install in the final stage is better evidence for the
  // deployed dependencies than the development lockfile or route bundles.
  if (runner && request.scripts !== 'skip' && request.scripts !== 'run') {
    log('Scanning the Dockerfile runner dependencies. Skipping the full application build.')
    const { runnerFiles } = await import('./runner.js')
    const result = await runnerFiles(runner, files, log)
    const scan = await inventory(
      result.bytes,
      `${name}.runner.tar`,
      result.scope,
      'runtime',
      result.bytes,
      result.copied,
    )
    postMessage({ outputs: [scan], sha })
    return
  }
  const runnerYarn = target.runnerYarn
  if (runnerYarn && request.scripts !== 'skip' && request.scripts !== 'run') {
    log('Scanning the Dockerfile Yarn runner dependencies. Skipping the full application build.')
    const { runnerYarnFiles } = await import('./runner.js')
    const result = await runnerYarnFiles(runnerYarn, files, log)
    const scan = await inventory(result.bytes, `${name}.runner.tar`, result.scope, 'runtime')
    postMessage({ outputs: [scan], sha })
    return
  }
  // A later setcap RUN needs the actual build output in the native builder.
  const allowMetadata = request.scripts !== 'run' && target.runtime?.capability === undefined
  const direct =
    allowMetadata && target.runtime?.buildArgs !== undefined && target.runtime.workDir !== undefined
  const scripts = request.scripts === 'run' || (request.scripts !== 'skip' && !routes && !direct)
  // An explicit source entry bypasses project scripts. For mixed projects,
  // let the build create assets before Go resolves its embed directives.
  const generated =
    !request.entry && scripts && hasProjectBuild(files, target.script)
      ? await projectBuild(files, executables, go, target, log, approve)
      : undefined
  let data: Uint8Array<ArrayBuffer>
  let scanOnly = false
  let scope: string
  if (go) {
    if (!(generated instanceof Map) && files.has('package.json')) {
      log(
        direct
          ? 'Resolving Go packages from the checkout. Skipping frontend assets for the scan.'
          : 'Using checked-in assets only. No frontend script ran. Generated UI files may be missing.',
      )
    }
    // Generated assets belong to the Go build stage. A final COPY from
    // the build context still sees the original checkout.
    const sources = generated instanceof Map ? new Map([...files, ...generated]) : files
    const checkoutRoot =
      hasGit &&
      target.runtime?.inventoryOnly === true &&
      (!request.directory || request.directory === '.')
    const release = hasGit
      ? await verifiedRelease(request, sha, checkoutRoot ? time : undefined)
      : undefined
    const revision = checkoutRoot
      ? {
          tag: checkoutVersion(
            sha,
            time,
            files.get('go.mod'),
            target.runtime?.implicitOutput === true,
            release?.tag,
          ),
          time,
        }
      : release
    if (revision && revision.tag !== release?.tag) {
      log(`Using the shallow checkout version ${revision.tag}${modified ? '+dirty' : ''}`)
    }
    if (release && revision?.tag === release.tag) {
      log(
        `Verified Go release ${release.tag} at ${sha}${modified ? ' (modified build context)' : ''}`,
      )
      // The driver supplied the resolved package and tags. A VERSION
      // reinspection of just the Dockerfile would discard them.
      if (direct && dockerfile && !driver && request.ref === release.tag) {
        target = targetFor(
          files,
          request.entry,
          await helper(
            module,
            'recipe',
            dockerfile,
            JSON.stringify({ version: release.tag, files: recipeFiles }),
          ),
        )
      }
    }
    const output = await goBuild(
      module,
      sources,
      target,
      allowMetadata,
      revision ? { ...revision, sha, modified } : undefined,
    )
    data = output.data
    scanOnly = output.scanOnly
    scope = scanOnly
      ? 'Scanned Go build information only. The ELF is not runnable.'
      : 'Scanned the Linux executable.'
    if (files.has('package.json') && !generated) {
      scope += ' No frontend build script ran.'
    }
  } else if (generated instanceof Uint8Array) {
    data = generated
    scope =
      'Scanned generated files. Hidden paths, bundled dependencies and internal relative links are included only in new outputs selected by the final Dockerfile stage.'
  } else {
    if (routes) {
      log(
        'Bundling Next.js routes and detected entries. Skipping project scripts, code generation and page rendering.',
      )
    }
    const locked =
      routes &&
      request.scripts !== 'skip' &&
      !files.has('package-lock.json') &&
      pnpmVersion(files) !== undefined
    data = await buildJS(files, target.entry, log, locked)
    scope = 'Scanned the selected bundles only. No project build script ran.'
    if (routes) {
      const imports = locked
        ? 'Includes bundled dependencies. Next.js and unresolved aliases stay external.'
        : 'Package imports in routes stay external.'
      scope = `Scanned route bundles and detected entries. ${imports} This omits Next.js production output and generated files.`
    }
  }
  const binaryName = scanOnly ? `${name}.buildinfo.elf` : name
  const filename = go ? binaryName : `${name}.tar`
  async function inventory(
    bytes: Uint8Array<ArrayBuffer>,
    path: string,
    description: string,
    operation: 'executable' | 'tar' | 'runtime',
    artifact = bytes,
    copied?: string[],
  ) {
    log(`Scanning ${path} with Bomscan`)
    const input = operation === 'runtime' ? JSON.stringify({ ...target.runtime, copied }) : path
    const json = await helper(module, operation, bytes, input)
    return {
      artifact: new File([artifact], path, {
        type: 'application/octet-stream',
      }),
      components: array(fields(parse(new TextDecoder().decode(json))).get('components')).length,
      sbom: new File(
        [json],
        `${path.endsWith('.tar') && operation !== 'executable' ? path.slice(0, -4) : path}.cdx.json`,
        {
          type: 'application/json',
        },
      ),
      scope: description,
    }
  }
  if (target.images.length > 0) {
    scope += ` Excluded Dockerfile images: ${target.images.join(', ')}.`
  }
  const runtime = target.runtime
  const coverage =
    runtime?.inventoryOnly === true
      ? ` Package inventory only. Ancillary files, embedded assets and other build steps are omitted.${runtime.checkScript === undefined ? '' : ` Skipped ${runtime.checkScript}.`}`
      : ''
  if (runtime?.base.startsWith('gcr.io/distroless/') === true || runtime?.base === 'scratch') {
    const root = await assembleRuntime(runtime, data, log, { files, executables })
    const description = `Scanned ${runtime.binary} and the temporary filesystem reconstructed from ${runtime.base}. ${scanOnly ? 'The ELF contains Go build information only and cannot run independently.' : 'Only the executable and CycloneDX are kept.'}`
    const result = await inventory(root, filename, description + coverage, 'runtime', data)
    postMessage({ outputs: [result], sha })
    return
  }
  const standalone = await inventory(data, filename, scope, go ? 'executable' : 'tar')
  const outputs: Inventory[] = [standalone]
  const warnings: string[] = []
  if (routes && !generated) {
    try {
      const { sourceInventory } = await import('./source-inventory.js')
      const locked = sourceInventory(files, name, sha)
      if (locked) {
        outputs.push(locked)
      }
    } catch (error) {
      warnings.push('The lockfile scan failed. Results cover the generated bundles only.')
      log(`Lockfile scan unavailable. ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  if (target.runtime) {
    const plan = target.runtime
    try {
      log(
        `Assembling ${plan.base} with ${scanOnly ? 'Go build information' : 'the executable'} at ${plan.binary}`,
      )
      const downloads =
        plan.downloads && plan.downloads.length > 0
          ? await downloadRuntimeFiles(plan.downloads, approve, log)
          : undefined
      const root = await assembleRuntime(plan, data, log, { files, executables }, downloads)
      let description = `Runtime filesystem from ${plan.base} with ${plan.binary}.${coverage}`
      if (plan.downloads && plan.downloads.length > 0) {
        description += ` Includes ${plan.downloads.map((entry) => entry.path).join(', ')}.`
      }
      if (scanOnly) {
        description += ' Contains scan-only Go build information. The application cannot run.'
      }
      if (plan.upgrade || plan.packages.length > 0) {
        description += ' Alpine package scripts were disabled.'
      }
      const path = `${name}.rootfs.tar`
      try {
        outputs.unshift(await inventory(root, path, description, 'runtime'))
      } catch (error) {
        standalone.scope += ' The runtime scan failed.'
        log(`Runtime scan failed. ${error instanceof Error ? error.message : String(error)}`)
        outputs.unshift({
          artifact: new File([root], path),
          scope: `${description} No runtime inventory available.`,
        })
      }
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      log(`Runtime scan unavailable. ${reason}`)
      const warning = `Runtime assembly did not complete. Results cover only ${filename}.`
      standalone.scope += ` ${warning}`
      warnings.push(warning)
    }
  }
  postMessage({ outputs, sha, warnings })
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
