import { createKernel, MemoryFs } from 'unkernel/web'
import type { KernelHandle } from 'unkernel/web'

import { readLayout } from '../../server/pnpm-lock.ts'
import type { BuildRequest, RepositoryBuild } from '../../shared/findings-model.ts'
import { fields, optional, parse } from '../../shared/json.ts'
import { buildFiles, preload } from './build-files.ts'
import { download, sha256 } from './inputs.ts'
import { libraryEntry, packageAt } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { stageFonts } from './next-fonts.ts'
import { gunzip, unpackPackage } from './npm-archive.ts'
import { npmInstall, npmLockProblem, npmProduction } from './npm-install.ts'
import { pnpmCommand } from './pnpm-command.ts'
import { pnpmLockMainText, unwrapPnpmLock } from './pnpm-lock.ts'
import { pnpmTool, pnpmVersion } from './pnpm-tool.ts'
import type { ScriptSettings } from './target.ts'
import { tscCommand } from './tsc.ts'

const bun = {
  url: 'https://registry.npmjs.org/@oven/bun-linux-aarch64-musl/-/bun-linux-aarch64-musl-1.4.2.tgz',
  sha512:
    '+Sm6y+lSiSFBOtXmnekp5Q6n1tUKlyv71FCPWBc61Cgb14T5eBs8SN/nh4MUCOKzONkI3O+as3MGUgikS4aCBQ==',
}
type Files = ReadonlyMap<string, Uint8Array>

/** What the scanner needs to know about the packages installed for a build. */
export interface InstalledPackages {
  readonly versions: Readonly<Record<string, readonly string[]>>
  readonly copied: readonly string[]
}

const project = '/tmp/project'
const packageRoot = '/tmp/node_modules'
const MiB = 1024 ** 2
const archiveMiB = 512

/** Whether the manifest declares the script, even if the guest cannot run it. */
export function declaresBuild(files: Files, name = 'build', path = 'package.json'): boolean {
  const script = optional(packageAt(files, path).get('scripts'), fields)?.get(name)
  return typeof script === 'string' && script.trim() !== ''
}

/** Whether the guest can install the project and run the script. */
export function hasProjectBuild(files: Files, name = 'build'): boolean {
  if (!declaresBuild(files, name)) {
    return false
  }
  const pkg = packageAt(files, 'package.json')
  if (files.has('package-lock.json')) {
    return (
      !pkg.has('workspaces') && npmLockProblem(packageAt(files, 'package-lock.json')) === undefined
    )
  }
  if (pnpmVersion(files) !== undefined) {
    const yaml = new TextDecoder().decode(files.get('pnpm-lock.yaml'))
    const lock = readLayout(pnpmLockMainText(yaml))?.document
    return lock?.get('lockfileVersion') === '9.0' && !lock.has('patchedDependencies')
  }
  const sections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']
  return (
    !pkg.has('workspaces') &&
    sections.every((field) => (optional(pkg.get(field), fields)?.size ?? 0) === 0)
  )
}

/** A full build falls back to the automatic choice if there is no script that the guest can run. */
export function scriptMode(
  { entry, scripts = 'auto' }: BuildRequest,
  supported: boolean,
): NonNullable<BuildRequest['scripts']> {
  return scripts === 'run' && (entry !== '' || !supported) ? 'auto' : scripts
}

/** What to report for a script that did not run. */
export function unrunScript(
  files: Files,
  name?: string,
  guest = 'Suspending' in WebAssembly,
): NonNullable<RepositoryBuild['script']> {
  if (!declaresBuild(files, name)) {
    return 'none'
  }
  return guest && hasProjectBuild(files, name) ? 'skipped' : 'unsupported'
}

/** Bun and its libraries for a guest. The guest runs the executable from this mount. */
export async function buildTools(inputs: MemoryFs, signal?: AbortSignal): Promise<void> {
  async function libraries() {
    const response = await fetch('./runtime-libs.tar.gz', { signal: signal ?? null })
    if (!response.ok) {
      throw new Error('Could not load the guest runtime libraries.')
    }
    inputs.writeFile('libs', await gunzip(new Uint8Array(await response.arrayBuffer())))
  }
  async function runtime() {
    await unpackPackage(await download(bun, undefined, signal), ['bun'], inputs)
  }
  await Promise.all([libraries(), runtime()])
}

/** Install the locked npm packages without running lifecycle scripts. */
async function installPackages(files: Files, modules: MemoryFs, log: BuildLog) {
  const root = 'node_modules/'
  const install = npmInstall(files)
  log(`Reading ${String(install.length)} locked packages for the build guest`, 33)
  const queue = install.values()
  let count = 0
  let size = 0
  let unpacked = 0
  function charge(length: number) {
    unpacked += length
    if (unpacked > 1536 * MiB) {
      throw new Error('Unpacked npm packages exceed 1.5 GiB.')
    }
  }
  async function fetchPackage() {
    for (const { path, pin } of queue) {
      // oxlint-disable-next-line no-await-in-loop -- limit concurrent registry downloads.
      const bytes = await download(pin)
      size += bytes.length
      if (size > 192 * MiB) {
        throw new Error('Locked package downloads exceed 192 MiB.')
      }
      // oxlint-disable-next-line no-await-in-loop -- release each archive before reading the next.
      await unpackPackage(bytes, [path.slice(root.length)], modules, charge)
      count++
      if (count % 25 === 0 || count === install.length) {
        log(
          `Verified ${String(count)} / ${String(install.length)} packages`,
          33 + (12 * count) / install.length,
        )
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(install.length, 16) }, fetchPackage))
  const commands: string[] = []
  for (const { path, target } of install.flatMap(({ bins }) => bins)) {
    const link = path.slice(root.length)
    commands.push(link)
    // Links in .bin always start with one parent step.
    const file = link.slice(0, link.lastIndexOf('.bin/')) + target.slice('../'.length)
    modules.writeLink(link, target)
    modules.setattr(file, { mode: 0o755 })
  }
  const { installedVersions } = await import('./pnpm-install.js')
  const manifests = npmProduction(files, (path) =>
    modules.exists(`${path.slice(root.length)}/package.json`),
  ).map((path) => `${path}/package.json`)
  return { commands, manifests, versions: installedVersions(modules, '') }
}

// No project content is interpolated into this script. Only the isolated guest
// executes the project's build.
export const setup = `
tar -xf /archives/libs -C /
ln -s /archives/bun/bin/bun /bin/bun
ln -s /archives/bun/bin/bun /bin/node
ln -s /bin/env /usr/bin/env
ln -s /lib/ld-musl-aarch64.so.1 /usr/bin/ldd
mkdir -p /tmp/node_modules
`

const UNSAFE = /[\p{Cc}\\]/u
const PRIVATE_PATH = /(?:^|\/)(?:\.|node_modules(?:\/|$))/u
const VITE_REPORT = /^(?:(?!\.|node_modules\/)[^/]+\/)*\.vite\/license\.(?:md|json)$/u
const GO_INPUT = /(?:^|\/)(?:go\.(?:mod|sum|work)|vendor\/)|\.(?:go|syso|s|h)$/iu

// Traced packages can use relative directory links. Only accept leading
// parent steps inside the deployment tree, never a path through another link.
function deploymentTarget(
  path: string,
  value: string,
  trees: readonly string[],
): string | undefined {
  const root = trees.find((tree) => path.startsWith(`${tree}/`))
  if (root === undefined || UNSAFE.test(value) || value.startsWith('/')) {
    return undefined
  }
  const dir = path
    .slice(root.length + 1)
    .split('/')
    .slice(0, -1)
  let descending = false
  for (const part of value.split('/')) {
    if (part === '..') {
      if (descending || dir.pop() === undefined) {
        return undefined
      }
    } else if (part && part !== '.') {
      descending = true
      dir.push(part)
    }
  }
  const target = `${root}/${dir.join('/')}`
  return descending && !path.startsWith(`${target}/`) ? target : undefined
}

// Never follow a guest symlink. A frontend build must not rewrite Go's
// package graph or introduce symlinks into the Go scan inputs.
export function generatedFiles(
  source: MemoryFs,
  files: Files,
  go: boolean,
  outputs: readonly string[] = [],
): { files: Set<string>; links: string[]; size: number } {
  const output = new Set<string>()
  const candidates = new Map<string, string>()
  const maxMiB = go ? 192 : archiveMiB
  const maxFiles = go ? 10000 : 50000
  // A new deployment directory may contain its own hidden files and bundled
  // dependencies. Never widen the export for an existing workspace or Go.
  const inputs = !go && outputs.length > 0 ? [...files.keys()] : []
  const trees = go
    ? []
    : outputs.filter(
        (root) => !files.has(root) && !inputs.some((key) => key.startsWith(`${root}/`)),
      )
  const dirs = ['']
  let size = 0
  while (dirs.length > 0) {
    const dir = dirs.pop() ?? ''
    for (const { name, type } of source.readdir(dir)) {
      if (UNSAFE.test(name)) {
        continue
      }
      const path = dir + name
      if (
        PRIVATE_PATH.test(path) &&
        (go || !VITE_REPORT.test(type === 'dir' ? `${path}/license.md` : path)) &&
        !trees.some(
          (root) =>
            path === root ||
            path.startsWith(`${root}/`) ||
            (type === 'dir' && root.startsWith(`${path}/`)),
        )
      ) {
        continue
      }
      if (type === 'dir') {
        dirs.push(`${path}/`)
      } else if (type === 'symlink' && trees.length > 0) {
        const target = deploymentTarget(path, source.readlink(path), trees)
        if (target !== undefined) {
          candidates.set(path, target)
        }
      } else if (type === 'file' && !(go && GO_INPUT.test(path))) {
        // MemoryFs.readFile copies the contents. The guest tar command only
        // needs paths, so read bytes here only for same-size input comparisons.
        const length = source.getattr(path).size
        if (length === undefined) {
          throw new Error(`Missing file size for ${path}.`)
        }
        const before = files.get(path)
        if (
          before?.length === length &&
          source.readFile(path).every((byte, i) => before[i] === byte)
        ) {
          continue
        }
        size += length
        output.add(path)
      }
      if (size > maxMiB * MiB) {
        throw new Error(`Build output exceeds ${String(maxMiB)} MiB.`)
      }
      if (output.size + candidates.size > maxFiles) {
        throw new Error(
          `Build output exceeds ${maxFiles.toLocaleString('en-US')} files including links.`,
        )
      }
    }
  }
  if (output.size === 0) {
    throw new Error('The build script did not create any exportable files.')
  }
  // Only actual files and their implicit parent directories exist in the
  // archive. Links to other links or to omitted paths cannot qualify.
  const links: string[] = []
  if (candidates.size > 0) {
    const targets = new Set<string>()
    for (const path of output) {
      let part = path
      while (part && !targets.has(part)) {
        targets.add(part)
        part = part.slice(0, Math.max(0, part.lastIndexOf('/')))
      }
    }
    for (const [path, target] of candidates) {
      if (targets.has(target)) {
        links.push(path)
      }
    }
  }
  return { files: output, links, size }
}

async function digest(source: MemoryFs, path: string) {
  return await sha256(source.readFile(path).slice())
}

const SCRIPT = /\.[cm]?js(?:\.map)?$/u

/** Generated scripts and source maps that are exact copies of project or installed files. Their
 * contents were bundled elsewhere, so the installed versions say nothing about them.
 * `before` is the script's start. Any guest write moves a file's ctime past it. */
export async function copiedScripts(
  source: MemoryFs,
  outputs: Iterable<string>,
  installed: MemoryFs,
  root: string,
  before: number,
  inputs: Files,
): Promise<string[]> {
  const sizes = new Map<number, string[]>()
  for (const path of outputs) {
    const { size = 0 } = source.getattr(path)
    if (size > 0 && SCRIPT.test(path)) {
      const paths = sizes.get(size) ?? []
      paths.push(path)
      sizes.set(size, paths)
    }
  }
  // Hash each file with a matching size once. Comparing pairs could grow quadratically.
  const originals = new Map<number, Set<string>>()
  for (const [path, bytes] of inputs) {
    if (sizes.has(bytes.length) && SCRIPT.test(path)) {
      const hashes = originals.get(bytes.length) ?? new Set()
      // oxlint-disable-next-line no-await-in-loop -- hold one file copy at a time.
      originals.set(bytes.length, hashes.add(await sha256(bytes.slice())))
    }
  }
  const dirs = [root]
  while (sizes.size > 0 && dirs.length > 0) {
    const dir = dirs.pop() ?? ''
    for (const { name, type } of installed.readdir(dir)) {
      const path = dir + name
      if (type === 'dir') {
        dirs.push(`${path}/`)
      } else if (type === 'file' && SCRIPT.test(name)) {
        const { size = 0, ctimeMs = Infinity } = installed.getattr(path)
        if (sizes.has(size) && ctimeMs <= before) {
          const hashes = originals.get(size) ?? new Set()
          // oxlint-disable-next-line no-await-in-loop -- hold one file copy at a time.
          originals.set(size, hashes.add(await digest(installed, path)))
        }
      }
    }
  }
  const copied: string[] = []
  for (const [size, hashes] of originals) {
    for (const path of sizes.get(size) ?? []) {
      // oxlint-disable-next-line no-await-in-loop -- hold one file copy at a time.
      if (hashes.has(await digest(source, path))) {
        copied.push(path)
      }
    }
  }
  return copied
}

async function pack(vm: KernelHandle, outputs: readonly string[]) {
  const archive = await vm.exec('tar', ['-cf', '-', '-T', '-'], {
    cwd: project,
    input: outputs.map((path) => `./${path}\n`).join(''),
    encoding: 'buffer',
    maxBuffer: archiveMiB * MiB,
  })
  const { stdout } = archive
  if (archive.exitCode !== 0 || stdout.length === 0 || !(stdout.buffer instanceof ArrayBuffer)) {
    throw new Error('Could not package build script outputs.')
  }
  return new Uint8Array(stdout.buffer, stdout.byteOffset, stdout.byteLength)
}

// Parse the lock in the guest with its existing YAML implementation. Keep the
// large workspace dependency tree on the mounted filesystem, outside tmpfs.
export async function readPnpmLock(
  vm: KernelHandle,
  root: string,
  signal?: AbortSignal,
): Promise<unknown> {
  const lock = await vm.exec(
    '/bin/bun',
    [
      '-e',
      'console.log(JSON.stringify(Bun.YAML.parse(await Bun.file(process.env.LOCKFILE).text())))',
    ],
    {
      cwd: '/tmp',
      env: {
        BUN_JSC_useJIT: 'false',
        BUN_INSTALL_AUTO: 'disable',
        LOCKFILE: `${root}/pnpm-lock.yaml`,
      },
      ...(signal ? { signal } : {}),
      maxBuffer: 16 * 1024 ** 2,
    },
  )
  if (lock.exitCode !== 0) {
    throw new Error(`Could not read the pnpm lockfile. ${lock.stderr.slice(-500)}`)
  }
  return unwrapPnpmLock(parse(lock.stdout))
}

export async function installBundlePackages(
  vm: KernelHandle,
  source: MemoryFs,
  root: string,
  log: BuildLog,
): Promise<void> {
  const { pnpmInstall } = await import('./pnpm-install.js')
  await pnpmInstall(await readPnpmLock(vm, root), source, log, root)
}

async function loadPnpm(inputs: MemoryFs, version: string, log: BuildLog) {
  log(`Loading pnpm ${version} for this project`)
  // pnpm 11's ARM64 binary requires glibc. Its JS CLI runs on the Bun
  // already installed as /bin/node in this musl build guest.
  const distribution = version.startsWith('11.') ? 'cli' : 'standalone'
  await unpackPackage(await pnpmTool(version, distribution), ['pnpm'], inputs)
  return `/archives/pnpm/${distribution === 'cli' ? 'bin/pnpm.mjs' : 'pnpm'}`
}

export function stageFiles(
  files: Files,
  executables: ReadonlySet<string>,
  copies: ScriptSettings['copies'],
): { source: MemoryFs; baseline: Files } {
  const source = new MemoryFs()
  const baseline = new Map(files)
  for (const [path, bytes] of files) {
    // Some repositories commit fixtures here. The locked install owns these directories.
    if (path.split('/').includes('node_modules')) {
      continue
    }
    source.writeFile(path, bytes.slice(), { mode: executables.has(path) ? 0o755 : 0o644 })
  }
  for (const { source: from, path } of copies ?? []) {
    const bytes = files.get(from)
    if (!bytes) {
      throw new Error(`Expected a regular Dockerfile source file at ${from}.`)
    }
    const prefix = path.endsWith('/') ? path : `${path}/`
    const directory =
      path.endsWith('/') || [...files.keys()].some((file) => file.startsWith(prefix))
    const dest = directory ? prefix + from.slice(from.lastIndexOf('/') + 1) : path
    if (dest.split('/').includes('node_modules')) {
      throw new Error('Cannot copy project files into node_modules.')
    }
    baseline.set(dest, bytes)
    source.writeFile(dest, bytes.slice(), { mode: executables.has(from) ? 0o755 : 0o644 })
  }
  return { source, baseline }
}

export async function projectBuild(
  files: Files,
  executables: ReadonlySet<string>,
  go: boolean,
  settings: ScriptSettings,
  log: BuildLog,
  approve: (url: string) => Promise<boolean>,
): Promise<
  | Map<string, Uint8Array>
  | {
      archive: Uint8Array<ArrayBuffer>
      compilers: string[]
      dependencies: Uint8Array<ArrayBuffer> | undefined
      packages: InstalledPackages | undefined
    }
> {
  const script = settings.script ?? 'build'
  const { source, baseline } = stageFiles(files, executables, settings.copies)
  const pnpm = files.has('package-lock.json') ? undefined : pnpmVersion(files)
  if (pnpm === undefined) {
    source.writeLink('node_modules', packageRoot)
  }
  const inputs = new MemoryFs()
  const modules = new MemoryFs()
  // The guest boots while these fill its mounts.
  const ready = Promise.all([
    buildTools(inputs),
    files.has('package-lock.json') ? installPackages(files, modules, log) : undefined,
  ])
  void Promise.allSettled([ready])
  const fonts = stageFonts(inputs, baseline)
  inputs.writeFile('build-files.mjs', preload + (fonts?.preload ?? ''))
  inputs.writeFile('pnpm-command.mjs', pnpmCommand, { mode: 0o755 })
  const file = buildFiles(inputs, approve, log)
  const tsc = tscCommand(
    new Map([
      [project, source],
      [packageRoot, modules],
    ]),
    log,
  )
  let pnpmPath: Promise<string> | undefined
  const vm = await createKernel({
    commands: {
      'bomscan-get': async ({ args }) => await file(args[0] ?? ''),
      'bomscan-pnpm': async () => await (pnpmPath ??= loadPnpm(inputs, pnpm ?? '', log)),
      ...tsc.commands,
    },
    kernel: new URL('../unkernel.wasm', location.href).href,
    // Workspace type checking can exceed 1 GiB. Use the desktop guest limit
    // for pnpm workspaces only. Wasm pages are committed as the guest uses them.
    memoryMiB: pnpm !== undefined && files.has('pnpm-workspace.yaml') ? 3584 : 1024,
    mounts: {
      [project]: { fs: source },
      [packageRoot]: { fs: modules },
      '/archives': { fs: inputs, readOnly: true },
    },
  })
  try {
    let [, installation] = await ready
    log(`Preparing the offline Linux guest (${String(vm.memoryMiB)} MiB)`, 46)
    const link = pnpm === undefined ? '' : 'ln -s /archives/pnpm-command.mjs /bin/pnpm'
    const installed = await vm.exec('sh', ['-ec', setup + link])
    if (installed.exitCode !== 0) {
      throw new Error(installed.stderr || 'Could not install build tools.')
    }
    let dependencies: Uint8Array<ArrayBuffer> | undefined
    if (pnpm !== undefined) {
      // The separate module keeps pnpm graph handling out of builds without locked packages.
      const [lock, { pnpmInstall }] = await Promise.all([
        readPnpmLock(vm, project),
        import('./pnpm-install.js'),
      ])
      installation = await pnpmInstall(lock, source, log)
    }
    const { commands = [], manifests = [], versions } = installation ?? {}
    tsc.replace(pnpm === undefined ? packageRoot : project, commands)
    if (
      manifests.length > 0 &&
      !go &&
      !files.has('Dockerfile') &&
      libraryEntry(packageAt(files, 'package.json'))
    ) {
      // Capture the verified manifests before the project can change them.
      dependencies = await pack(vm, manifests)
    }
    log(`Running package.json ${script} in the offline guest`, 60)
    const manager = pnpm === undefined ? '/bin/bun' : '/bin/pnpm'
    const args = pnpm === undefined ? ['run', '--bun', script] : ['run', script]
    const started = Date.now()
    const child = await vm.spawn(manager, args, {
      pty: false,
      cwd: project,
      env: {
        NO_COLOR: '1',
        ...fonts?.environment,
        ...settings.environment,
        BUN_OPTIONS: '--preload=/archives/build-files.mjs',
        PATH: '/tmp/node_modules/.bin:/bin:/usr/bin',
        ...(pnpm === undefined
          ? {}
          : {
              PATH: '/tmp/project/node_modules/.bin:/bin:/usr/bin',
              npm_execpath: '/bin/pnpm',
              npm_config_user_agent: `pnpm/${pnpm} npm/? linux arm64`,
              PNPM_CONFIG_OFFLINE: 'true',
              PNPM_CONFIG_PM_ON_FAIL: 'ignore',
              PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN: 'false',
            }),
        BUN_JSC_useJIT: 'false',
        BUN_DISABLE_CRASH_REPORTING: '1',
        BUN_INSTALL_AUTO: 'disable',
        CI: 'true',
      },
    })
    await child.stdin.close()
    // Drain both streams concurrently so large projects can report progress
    // while still bounding the size of the build log and error message.
    let displayed = 0
    const read = async (stream: ReadableStream<Uint8Array>) => {
      const decoder = new TextDecoder()
      let tail = ''
      for await (const chunk of stream) {
        let text = decoder.decode(chunk, { stream: true })
        if (displayed < 100 && text.trim()) {
          log(`Guest · ${text.trim().slice(0, 512)}`)
          displayed++
          // On failure the dashboard appends the tail to this same log.
          text = text.trimStart().slice(512)
        }
        tail = (tail + text).slice(-2000)
      }
      return tail.trim()
    }
    const [stdout, stderr] = await Promise.all([read(child.stdout), read(child.stderr)])
    const status = await child.ended
    if (status.type !== 'exit' || status.code !== 0) {
      if (displayed && !stdout && !stderr) {
        throw new Error('Project build failed. See the build log for details.')
      }
      throw new Error(`Project build failed.\n${stdout}\n${stderr}`)
    }
    const { files: outputs, links, size } = generatedFiles(source, baseline, go, settings.outputs)
    log(
      `Generated ${String(outputs.size)} ${outputs.size === 1 ? 'file' : 'files'} (${(size / MiB).toFixed(1)} MiB) including ${[...outputs].slice(0, 4).join(', ')}`,
    )
    if (links.length > 0) {
      log(
        `Preserving ${String(links.length)} relative ${links.length === 1 ? 'link' : 'links'} inside generated outputs`,
      )
    }
    if (go) {
      return new Map([...outputs].map((path) => [path, source.readFile(path)]))
    }
    const [tree, root] = pnpm === undefined ? [modules, ''] : [source, 'node_modules/.pnpm/']
    // A script can delete its packages. Copies are then unknown, so withhold the versions too.
    const packages =
      versions && tree.exists(root)
        ? {
            versions: Object.fromEntries(versions),
            copied: await copiedScripts(source, outputs, tree, root, started, baseline),
          }
        : undefined
    return {
      archive: await pack(vm, [...outputs, ...links]),
      compilers: [...tsc.compilers],
      dependencies,
      packages,
    }
  } finally {
    await vm.stop()
  }
}
