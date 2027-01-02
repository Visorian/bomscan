import type { BuildRequest } from '../../shared/findings-model.ts'
import { array, fields, parse, string } from '../../shared/json.ts'
import { dependencyBuild } from './dependency-build.ts'
import { goList, loadDriver } from './go-driver.ts'
import type { GoDriver } from './go-driver.ts'
import { makeGoBuild } from './go-make.ts'
import { checkoutVersion, inventorySDK, matchesModule, requestedSDK, selectSDK } from './go-sdk.ts'
import type { GoRevision } from './go-sdk.ts'
import { sha256 } from './inputs.ts'
import { packageAt } from './javascript-npm.ts'
import { buildJS, nextRoutes, rootSource } from './javascript.ts'
import { librarySource, lockedLibrary, sourceFirst } from './library-source.ts'
import { ROOT_BUILD } from './messages.ts'
import type { BuildMessage, Inventory } from './messages.ts'
import { pnpmVersion } from './pnpm-tool.ts'
import { libraryPins, workspacePins } from './pnpm-workspace.ts'
import type { WorkspaceOption } from './pnpm-workspace.ts'
import { productionFiles } from './production-files.ts'
import {
  declaresBuild,
  hasProjectBuild,
  projectBuild,
  scriptMode,
  unrunScript,
} from './project-script.ts'
import type { InstalledPackages } from './project-script.ts'
import { checkout, verifiedRelease } from './repository.ts'
import { downloadRuntimeFiles } from './runtime-downloads.ts'
import { assembleRuntime, loadBase } from './runtime.ts'
import type { RuntimeBase } from './runtime.ts'
import { rustBuild } from './rust-evidence.ts'
import { targetFor } from './target.ts'

declare function postMessage(message: BuildMessage): void
declare class Go {
  readonly importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

async function promptUser(
  message: { approval: string } | { workspaces: WorkspaceOption[] },
): Promise<unknown> {
  return await new Promise<unknown>((resolve) => {
    globalThis.addEventListener(
      'message',
      (event: MessageEvent<unknown>) => {
        resolve(event.data)
      },
      { once: true },
    )
    postMessage(message)
  })
}

async function approve(url: string): Promise<boolean> {
  return (await promptUser({ approval: url })) === url
}

// Each worker handles one scan. Discovery can download modules before the
// main dependency walk, and parallel work can finish out of order.
let progress = 0
function log(message: string, percent?: number): void {
  if (percent !== undefined && percent > progress) {
    progress = percent
    postMessage({ log: message, percent })
  } else {
    postMessage({ log: message })
  }
}

/** Only the build worker sees the Go bridge. Each call releases its Wasm heap on exit. */
async function helper(
  module: WebAssembly.Module,
  operation:
    | 'ignore'
    | 'recipe'
    | 'tar'
    | 'wheels'
    | 'executable'
    | 'runtime'
    | 'go-list'
    | 'go-elf',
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
  preloaded: GoDriver | undefined,
  builderSDK: Promise<string> | undefined,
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
  const requested = await (builderSDK ?? requestedSDK(sources, plan?.builder))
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
  log(`Using Go ${sdk.version} for Linux amd64`, 33)
  const makefile = sources.get('Makefile')
  const encode = new TextEncoder()
  const decoder = new TextDecoder()
  const command =
    plan?.buildArgs ??
    (plan?.makeTarget !== undefined && makefile
      ? makeGoBuild(
          decoder.decode(makefile),
          plan.makeTarget,
          plan.makeOutput,
          sources,
          plan.defaultMake,
        )
      : undefined)
  if (plan?.makeTarget !== undefined && !command) {
    throw new Error(`Could not verify the Go command and output for make ${plan.makeTarget}.`)
  }
  // With no builder command the runtime may copy a missing prebuilt file.
  // Describe that file to the native shim without building or executing it.
  let args = command ?? [
    'build',
    '-trimpath',
    '-o',
    plan?.binary ?? '/s/app',
    files.has('/s/vendor/modules.txt') ? '-mod=vendor' : '-mod=readonly',
  ]
  const build = args
  async function select(entry: string) {
    if (!command) {
      args = [...build, entry]
    }
    const query = await helper(module, 'go-list', encode.encode(JSON.stringify(args)))
    return array(parse(decoder.decode(query))).map((arg) => string(arg))
  }
  const selection =
    command || target.entry
      ? await select(target.entry)
      : { requireSingle: plan !== undefined, select }
  const driver = preloaded?.directory === sdk.directory ? preloaded : loadDriver(sdk.directory)
  const { output: listing, downloaded } = await goList(files, driver, log, selection)
  // The native shim inspects Git after go list. At the official image's
  // GOPATH root, downloaded modules are untracked files inside the checkout.
  const modified = revision?.modified === true || (plan?.workDir === '/go' && downloaded)
  // A local prebuild used cmd/go's version stamping. Ignore release tags
  // belonging to a different major of the checked-out module.
  const stamp =
    revision !== undefined &&
    (command !== undefined || matchesModule(revision.tag, sources.get('go.mod')))
  const metadata = JSON.stringify({
    args,
    goVersion: `go${sdk.version}`,
    goos: 'linux',
    goarch: 'amd64',
    goamd64: 'v1',
    cgoEnabled: '0',
    workDir: plan?.workDir ?? '/s',
    stage: plan?.builderStage ?? 0,
    command: plan?.builderCommand ?? 0,
    ...(stamp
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
  log('Generated scan-only Go build information. No runnable executable was compiled.', 64)
  return data
}

const NO_NPM = ' The npm packages in this repository are not covered.'
const loadScanner = async () => await WebAssembly.compileStreaming(fetch('./pilot.wasm'))

async function run(request: BuildRequest): Promise<void> {
  let scanner: Promise<WebAssembly.Module> | undefined
  let goDriver: GoDriver | undefined
  function started(go: boolean): void {
    scanner ??= loadScanner()
    void Promise.allSettled([scanner])
    goDriver = go ? loadDriver('./') : undefined
  }
  let project = await checkout(request, log, started)
  if (project.input) {
    const { files, input, name, sha } = project
    const result = await dependencyBuild(
      input,
      files,
      name,
      sha,
      log,
      request.pythonVersion,
      async (wheels) => {
        await import(new URL('wasm_exec.js', location.href).href)
        return await helper(await (scanner ?? loadScanner()), 'wheels', wheels)
      },
    )
    postMessage({ ...result, script: 'none', sha })
    return
  }
  let selected: WorkspaceOption | undefined
  if (project.workspace) {
    const { options } = project.workspace
    const full = request.scripts === 'run'
    const root =
      full && hasProjectBuild(project.files) ? [{ name: 'Full build', path: ROOT_BUILD }] : []
    log('Choose what to scan in this workspace.', 24)
    const choice = await promptUser({ workspaces: [...root, ...options] })
    if (full && choice === ROOT_BUILD) {
      // The package list needs only manifests. Skip mode reads every file and offers no packages.
      project = await checkout({ ...request, ref: project.sha, scripts: 'skip' }, log, started)
    } else {
      selected = options.find((item) => item.path === choice)
      if (!selected) {
        throw new Error('Choose a package from this workspace.')
      }
    }
  }
  const { files, executables, name, sha, time, workspace } = project
  // Docker ignore rules can remove these files below.
  const npm = [...files.keys()].some((path) => `/${path}`.endsWith('/package.json'))
  log('Loading the SBOM scanner', 25)
  await import(new URL('wasm_exec.js', location.href).href)
  const module = await (scanner ?? loadScanner())
  const dockerfile = files.get('Dockerfile')
  let recipe: Uint8Array | undefined
  let driver: ReadonlyMap<string, unknown> | undefined
  let moduleOutput = false
  let recipeFiles: Record<string, string> | undefined
  if (dockerfile) {
    log(`Dockerfile · sha256:${await sha256(dockerfile.slice())}`, 27)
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
  const rootEntry = selected?.path === '.' ? rootSource(files) : undefined
  if (project.rootInstall === true || (workspace && selected && rootEntry === undefined)) {
    const choice = selected ?? { name, path: '.' }
    log(`Following production dependencies of ${choice.name} in pnpm-lock.yaml`, 32)
    const pins = workspace
      ? workspacePins(workspace, choice.path)
      : libraryPins(files, 'x64', 'glibc')
    if (!pins) {
      throw new Error('Expected a supported pnpm v9 production lockfile.')
    }
    const { bytes, warnings } = await productionFiles(
      pins,
      project.rootInstall === true ? 'pnpm-lock.yaml' : 'pnpm',
      log,
    )
    const scope = `Production dependencies of ${choice.name} (${choice.path}) for Linux x64 with glibc. Scanned verified manifests, native Node addons, Windows binaries and Java archives.${warnings.length > 0 ? '' : ' Checked dependencies for bundled JavaScript.'} Excludes workspace source, build output and lifecycle scripts.`
    const scan = await inventory(
      bytes,
      choice.path === '.' ? `${name}.tar` : `${name}-${choice.path.replaceAll('/', '-')}.tar`,
      scope,
      'tar',
    )
    const manifest = choice.path === '.' ? 'package.json' : `${choice.path}/package.json`
    postMessage({
      outputs: [{ ...scan, kind: 'dependencies' }],
      warnings,
      script: declaresBuild(files, 'build', manifest) ? 'skipped' : 'none',
      sha,
      ...(selected ? { workspace: selected.path } : {}),
    })
    return
  }
  if (target.images.length > 0) {
    log(`Dockerfile bases: ${target.images.join(', ')}`, 28)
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
      log(`Excluded ${String(omitted.length)} paths using Docker ignore rules`, 29)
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
  log(`Selected ${target.language} scan`, 30)
  const go = target.language === 'Go'
  const ifSkipped = unrunScript(files, target.script)
  const supported = ifSkipped === 'skipped'
  const mode = scriptMode(request, supported)
  if (request.scripts === 'run' && mode !== 'run' && ifSkipped !== 'none') {
    log(
      request.entry
        ? 'The entry point replaces the build script.'
        : 'Bomscan cannot run the build script of this project. Using the automatic scan.',
    )
  }
  const routes = !go && !target.entry && nextRoutes(files).length > 0
  const warnings: string[] = []
  /** The packages of a supported final Dockerfile stage. They need no application build. */
  async function finalStage(): Promise<Inventory | undefined> {
    const { runner, runnerYarn, staticAlpine, staticBase } = target
    if (staticBase !== undefined) {
      log('Reading the final Nginx package inventory', 35)
      const { alpineInventory } = await import('./nginx.ts')
      return { ...(await alpineInventory(staticBase, name, log)), kind: 'runtime' }
    }
    if (staticAlpine) {
      log('Reconstructing the final Alpine package inventory', 35)
      const { staticAlpineFiles } = await import('./static-alpine.ts')
      const { bytes, scope } = await staticAlpineFiles(staticAlpine, log)
      return {
        ...(await inventory(bytes, `${name}.rootfs.tar`, scope, 'runtime')),
        kind: 'runtime',
      }
    }
    if (runner) {
      log('Scanning the Dockerfile runner dependencies', 32)
      const { runnerFiles } = await import('./runner.js')
      const { bytes, copied, scope, warnings: omitted } = await runnerFiles(runner, files, log)
      warnings.push(...omitted)
      return {
        ...(await inventory(bytes, `${name}.runner.tar`, scope, 'runtime', bytes, copied)),
        kind: 'runtime',
      }
    }
    if (runnerYarn) {
      log('Scanning the Dockerfile Yarn runner dependencies', 32)
      const { runnerYarnFiles } = await import('./runner.js')
      const { bytes, scope } = await runnerYarnFiles(runnerYarn, files, log)
      return {
        ...(await inventory(bytes, `${name}.runner.tar`, scope, 'runtime')),
        kind: 'runtime',
      }
    }
    return undefined
  }
  // An independent install in the final stage is better evidence for the
  // deployed dependencies than the development lockfile or route bundles.
  const stage = mode === 'auto' ? await finalStage() : undefined
  if (stage) {
    log('The final stage needs no application build. Skipping it.')
    postMessage({ outputs: [stage], script: ifSkipped, sha, warnings })
    return
  }
  const direct = target.runtime?.buildArgs !== undefined && target.runtime.workDir !== undefined
  const scripts = mode === 'run' || (mode === 'auto' && !routes && !direct)
  // An explicit source entry bypasses project scripts. For mixed projects,
  // let the build create assets before Go resolves its embed directives.
  const scripted = !request.entry && scripts && supported
  // Bundling the source in place of a script needs no guest.
  const replaceable = !request.entry && scripts && hasProjectBuild(files, target.script)
  const consumer = go || dockerfile !== undefined
  const compiled = replaceable ? librarySource(files, mode, consumer) : []
  const library =
    replaceable && compiled.length === 0
      ? lockedLibrary(files, mode, consumer, log, scripted)
      : undefined
  const source = library?.entries ?? compiled
  const { bundle, generated } = await sourceFirst(
    source,
    async () => {
      // Verify the dependencies first. A failure here costs less than one after bundling.
      const dependencies = library && (await productionFiles(library.pins, 'pnpm', log))
      return { ...(await buildJS(files, '', log, library ? 'pinned' : 'bundle')), dependencies }
    },
    scripted
      ? async () =>
          await projectBuild(files, executables, go, target, log, approve).catch(
            (error: unknown) => {
              if (mode !== 'run') {
                throw error
              }
              const reason = error instanceof Error ? error.message : String(error)
              throw new Error(`The full build failed. You can try Fast scan instead.\n${reason}`, {
                cause: error,
              })
            },
          )
      : undefined,
    log,
  )
  let data: Uint8Array<ArrayBuffer>
  let scope: string
  let base: Promise<RuntimeBase> | undefined
  let packages: InstalledPackages | undefined
  if (go) {
    const plan = target.runtime
    const sdk =
      plan?.inventoryOnly === true && plan.builder !== undefined
        ? inventorySDK(plan.builder, log)
        : undefined
    if (plan && plan.base !== 'scratch' && !plan.base.startsWith('gcr.io/distroless/')) {
      base = loadBase(plan.base, plan.inventoryOnly === true, log)
    }
    // Both are awaited later. A failed Go build must not leave them unhandled.
    void Promise.allSettled([sdk, base])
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
    data = await goBuild(
      module,
      sources,
      target,
      goDriver,
      sdk,
      revision ? { ...revision, sha, modified } : undefined,
    )
    scope = 'Scanned Go build information only. The ELF is not runnable.'
    if (files.has('package.json') && !generated) {
      scope += ' No frontend build script ran.'
    }
    if (npm) {
      scope += NO_NPM
    }
  } else if (bundle) {
    data = bundle.archive
    scope = `Scanned the source bundle for ${source.join(', ')}.`
  } else if (generated && !(generated instanceof Map)) {
    data = generated.archive
    packages = generated.packages
    scope = 'Scanned files generated by the project script, including any Vite license reports.'
    if ((target.outputs?.length ?? 0) > 0) {
      scope +=
        ' Other hidden files, node_modules and relative links are included only in new outputs selected by the final Dockerfile stage.'
    }
    if (
      !generated.dependencies &&
      ['dependencies', 'optionalDependencies', 'peerDependencies'].some((section) =>
        packageAt(files, 'package.json').has(section),
      )
    ) {
      scope += ' Packages that these files import but do not contain are not listed here.'
    }
    if (source.length > 0) {
      scope += ` The faster scan of ${source.join(', ')} failed.`
    }
  } else {
    if (routes) {
      log(
        'Bundling Next.js routes and detected entries. Skipping project scripts, code generation and page rendering.',
      )
    }
    const locked =
      routes &&
      mode !== 'skip' &&
      !files.has('package-lock.json') &&
      pnpmVersion(files) !== undefined
    const built = await buildJS(
      files,
      rootEntry ?? target.entry,
      log,
      locked ? 'install' : 'bundle',
    )
    data = built.archive
    warnings.push(...built.warnings)
    scope = 'Scanned the selected bundles only. No project build script ran.'
    if (routes) {
      const imports = locked
        ? 'Includes bundled dependencies. Next.js and unresolved aliases stay external.'
        : 'Package imports in routes stay external.'
      scope = `Scanned route bundles and detected entries. ${imports} This omits Next.js production output and generated files.`
    }
  }
  const filename = go ? `${name}.buildinfo.elf` : `${name}.tar`
  async function inventory(
    bytes: Uint8Array<ArrayBuffer>,
    path: string,
    description: string,
    operation: 'executable' | 'tar' | 'runtime',
    artifact = bytes,
    copied?: string[],
    installed?: InstalledPackages,
  ) {
    log(`Scanning ${path} with Bomscan`, operation === 'executable' && target.runtime ? 66 : 81)
    let input = path
    if (operation === 'runtime') {
      input = JSON.stringify({ ...target.runtime, copied })
    } else if (installed) {
      // Licence reports in generated bundles can name packages without their versions.
      input = JSON.stringify(installed)
    }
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
    scope += ` This artifact excludes packages from the Dockerfile images (${target.images.join(', ')}).`
  }
  const runtime = target.runtime
  // A frontend script can add embedded files, but no Go modules.
  const unrun = go ? 'none' : ifSkipped
  const script = generated ? 'ran' : unrun
  const coverage =
    runtime?.inventoryOnly === true
      ? ` Package inventory only. Ancillary files, embedded assets and other build steps are omitted.${runtime.checkScript === undefined ? '' : ` Skipped ${runtime.checkScript}.`}`
      : ''
  if (runtime?.base.startsWith('gcr.io/distroless/') === true || runtime?.base === 'scratch') {
    const root = await assembleRuntime(runtime, data, log, { files, executables })
    const description = `Scanned ${runtime.binary} and the temporary filesystem reconstructed from ${runtime.base}. The ELF contains Go build information only and cannot run independently.${npm ? NO_NPM : ''}`
    const result = await inventory(root, filename, description + coverage, 'runtime', data)
    postMessage({
      outputs: [{ ...result, kind: 'runtime' }],
      script,
      sha,
    })
    return
  }
  const built = generated ? 'generated' : 'source'
  const standalone: Inventory = {
    ...(await inventory(
      data,
      filename,
      scope,
      go ? 'executable' : 'tar',
      data,
      undefined,
      packages,
    )),
    kind: go ? 'go' : built,
  }
  const outputs: Inventory[] = [standalone]
  warnings.push(...(bundle?.warnings ?? []), ...(bundle?.dependencies?.warnings ?? []))
  const dependencies =
    bundle?.dependencies?.bytes ?? (generated instanceof Map ? undefined : generated?.dependencies)
  if (dependencies) {
    outputs.push({
      ...(await inventory(
        dependencies,
        `${name}.dependencies.tar`,
        bundle
          ? 'Checked locked pnpm runtime packages for Linux arm64 with musl. Some may also appear in the source bundle.'
          : 'Checked the library’s locked runtime dependencies for Linux arm64 with musl. Some may also appear in the build output.',
        'tar',
      )),
      kind: 'dependencies',
    })
  }
  if (mode === 'run') {
    try {
      const final = await finalStage()
      if (final) {
        outputs.push(final)
      }
    } catch (error) {
      warnings.push('The packages of the final Dockerfile stage were not scanned.')
      log(`Final stage unavailable. ${error instanceof Error ? error.message : String(error)}`)
    }
  }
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
      log(`Assembling ${plan.base} with Go build information at ${plan.binary}`, 68)
      const downloads =
        plan.downloads && plan.downloads.length > 0
          ? await downloadRuntimeFiles(plan.downloads, approve, log)
          : undefined
      const root = await assembleRuntime(plan, data, log, { files, executables }, downloads, base)
      let description = `Runtime filesystem from ${plan.base} with ${plan.binary}.${coverage}`
      if (plan.downloads && plan.downloads.length > 0) {
        description += ` Includes ${plan.downloads.map((entry) => entry.path).join(', ')}.`
      }
      description += ` Contains scan-only Go build information. The application cannot run.${npm ? NO_NPM : ''}`
      if (plan.upgrade || plan.packages.length > 0) {
        description += ' Alpine package scripts were disabled.'
      }
      const path = `${name}.rootfs.tar`
      try {
        const image = await inventory(root, path, description, 'runtime')
        outputs.unshift({ ...image, kind: 'runtime' })
      } catch (error) {
        standalone.scope += ' The runtime scan failed.'
        log(`Runtime scan failed. ${error instanceof Error ? error.message : String(error)}`)
        outputs.unshift({
          artifact: new File([root], path),
          kind: 'runtime',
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
  postMessage({
    outputs,
    script,
    sha,
    warnings,
    ...(selected ? { workspace: selected.path } : {}),
  })
}

async function start(request: BuildRequest | File): Promise<void> {
  try {
    if (request instanceof File) {
      postMessage(await rustBuild(request, log))
      return
    }
    await run(request)
  } catch (error) {
    postMessage({ error: error instanceof Error ? error.message : String(error) })
  }
}

globalThis.addEventListener(
  'message',
  (event: MessageEvent<BuildRequest | File>) => {
    void start(event.data)
  },
  { once: true },
)
