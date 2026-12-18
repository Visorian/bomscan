import { createKernel, MemoryFs } from 'unkernel/web'
import type { KernelHandle } from 'unkernel/web'

import { fields, parse } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { configuredEntries } from './javascript-config.ts'
import type { BrowserBundle } from './javascript-config.ts'
import {
  lockedPackages,
  PACKAGE,
  packageAt,
  requirement,
  resolvePackage,
} from './javascript-npm.ts'
import type { Manifest, PackagePin } from './javascript-npm.ts'

const compiler = {
  url: 'https://registry.npmjs.org/@esbuild/linux-arm64/-/linux-arm64-0.28.2.tgz',
  sha512:
    'pW4AC0P3it8c7do9MVM4p51FzHzdM/TZrerurgRcHJ2WTa1VQ1CIq18xncfpBJw4ojkiZZrKW2yIBWBP92j6Ug==',
}

type Files = ReadonlyMap<string, Uint8Array>
const SOURCE = '/tmp/project/source'
const OUT = '/tmp/output'
const STORE = '../../node_modules/.bun/'
const SCRIPT = /\.[cm]?[jt]sx?$/u
const DECLARATION = /\.d\.[cm]?ts$/u
const CJS = /\.c[jt]s$/u
const WORKSPACE = /^(?<dir>(?:apps|packages)\/[^/]+\/)package\.json$/u
const ENTRY_NAMES = [
  'src/index',
  'src/main',
  'source/index',
  'index',
  'main',
  'lib/index',
  'src/cli',
  'cli',
]
const EXTENSIONS = ['ts', 'tsx', 'js', 'jsx', 'mjs', 'mts', 'cjs', 'cts']
const MISSING =
  /^✘ \[ERROR\] Could not resolve "(?<pkg>(?:@[^/"]+\/)?[^/"]+)(?:\/[^"]*)?"\n\n +(?<issuer>[^\n]+):\d+:\d+:/gmu

function relative(path: string) {
  return (
    !path.includes('\\') &&
    !path.includes('\0') &&
    path
      .split('/')
      .every((part) => part !== '' && part !== '.' && part !== '..' && part !== 'node_modules')
  )
}

function sourceFile(path: string) {
  return relative(path) && !path.includes('=') && SCRIPT.test(path) && !DECLARATION.test(path)
}

function clean(path: string) {
  return path.startsWith('./') ? path.slice(2) : path
}

function declared(value: unknown): string[] {
  if (typeof value === 'string') {
    return [value]
  }
  if (value === null || typeof value !== 'object') {
    return []
  }
  if (Array.isArray(value)) {
    return value.flatMap((item) => declared(item))
  }
  const options = fields(value)
  return ['.', 'source', 'import', 'default', 'require'].flatMap((key) =>
    declared(options.get(key)),
  )
}

function guess(files: Files, dir: string, manifest: Manifest, conventional = true) {
  const hints = ['source', 'exports', 'module', 'main', 'browser', 'bin']
    .flatMap((field) => declared(manifest.get(field)))
    .map((path) => clean(path))
  const defaults = conventional
    ? ENTRY_NAMES.flatMap((name) => EXTENSIONS.map((ext) => `${name}.${ext}`))
    : []
  return [...hints, ...defaults]
    .map((file) => dir + file)
    .find((file) => sourceFile(file) && files.has(file))
}

function manifestAt(path: string, manifests: ReadonlyMap<string, Manifest>) {
  let directory = path
  while (directory.includes('/')) {
    directory = directory.slice(0, directory.lastIndexOf('/'))
    const manifest = manifests.get(`${directory}/`)
    if (manifest) {
      return { manifest, directory }
    }
  }
  return { manifest: manifests.get('') ?? new Map<string, unknown>(), directory: '' }
}

interface Plan {
  readonly entries: string[]
  readonly aliases: string[]
  readonly groups: Map<string, string[]>
  readonly manifests: Map<string, Manifest>
  readonly browser: Map<string, BrowserBundle>
}

export function javascriptPlan(files: Files, entry: string, log?: (message: string) => void): Plan {
  const root = packageAt(files, 'package.json')
  const manifests = new Map([['', root]])
  const workspaces = new Map<string, string>()
  for (const path of files.keys()) {
    if (!relative(path)) {
      throw new Error(`Invalid JavaScript source path: ${path}`)
    }
    const dir = WORKSPACE.exec(path)?.groups?.['dir']
    if (dir !== undefined) {
      const manifest = packageAt(files, path)
      manifests.set(dir, manifest)
      const name = manifest.get('name')
      const target = guess(files, dir, manifest)
      if (target !== undefined && typeof name === 'string' && PACKAGE.test(name)) {
        workspaces.set(name, target)
      }
    }
  }

  const { entries: configured, browser } = configuredEntries(
    files,
    entry.trim() ? new Map() : manifests,
    sourceFile,
    log,
  )
  const conventional = workspaces.size === 0 && configured.size === 0 && browser.size === 0
  const rootEntry = guess(files, '', root, conventional)
  const defaults = rootEntry === undefined ? [...workspaces.values()] : [rootEntry]
  const entries = entry.trim()
    ? entry.split(',').map((path) => clean(path.trim()))
    : [...new Set([...defaults, ...configured, ...browser.keys()])].toSorted()
  if (entries.length === 0) {
    throw new Error(
      'No JavaScript entry found. Specify a repository-relative .js, .ts or .tsx path.',
    )
  }
  const groups = new Map<string, string[]>()
  for (const file of new Set(entries)) {
    if (browser.has(file)) {
      continue
    }
    if (!sourceFile(file) || !files.has(file)) {
      throw new Error(`Missing or invalid JavaScript entry: ${file}`)
    }
    const { manifest } = manifestAt(file, manifests)
    const cjs = CJS.test(file) || (file.endsWith('.js') && manifest.get('type') !== 'module')
    const format = cjs ? 'cjs' : 'esm'
    const list = groups.get(format) ?? []
    list.push(`./${file}`)
    groups.set(format, list)
  }
  const aliases = [...workspaces].map(([name, path]) => `--alias:${name}=./${path}`)
  return { entries, aliases, groups, manifests, browser }
}

function sourceBytes(data: Uint8Array, bundle?: BrowserBundle) {
  if (!bundle || bundle.replacements.size === 0) {
    return data
  }
  let text = new TextDecoder().decode(data)
  for (const [key, value] of bundle.replacements) {
    text = text.replaceAll(key, () => value)
  }
  return new TextEncoder().encode(text)
}

async function command(vm: KernelHandle, file: string, args: string[], input?: Uint8Array) {
  const result = await vm.exec(file, args, input ? { input } : {})
  if (result.exitCode !== 0) {
    throw new Error(result.stderr || `${file} stopped in the build guest.`)
  }
  return result.stdout
}

interface DependencyLink {
  name: string
  directory: string
  spec: string
}

export function missingPackages(
  diagnostics: string,
  manifests: ReadonlyMap<string, Manifest>,
  installed: ReadonlySet<string>,
): Map<string, DependencyLink> {
  const pending = new Map<string, DependencyLink>()
  function enqueue(directory: string, name: string, spec: string) {
    const key = `${directory}node_modules/${name}`
    if (!installed.has(key)) {
      pending.set(key, { name, directory, spec })
    }
  }
  for (const match of diagnostics.matchAll(MISSING)) {
    const { pkg: name, issuer } = match.groups ?? {}
    if (name === undefined || issuer === undefined || !PACKAGE.test(name)) {
      continue
    }
    const { manifest, directory } = manifestAt(issuer, manifests)
    const spec = requirement(manifest, name)
    if (spec === null) {
      continue
    }
    enqueue(directory ? `${directory}/` : '', name, spec)
    // A root link is also visible to every workspace. Shadow it before
    // esbuild runs again, including workspaces bundled in a later format.
    if (!directory) {
      for (const [dir, workspace] of manifests) {
        if (!dir || dir.startsWith(STORE)) {
          continue
        }
        const local = requirement(workspace, name)
        if (local !== null && local !== spec) {
          enqueue(dir, name, local)
        }
      }
    }
  }
  return pending
}

// Keep each package's links next to its real versioned directory. The source maps
// retain the package identities and unrelated importers can use different versions.
async function install(
  vm: KernelHandle,
  name: string,
  directory: string,
  src: MemoryFs,
  pin: PackagePin,
  manifests: Map<string, Manifest>,
  log: (message: string) => void,
) {
  const key = `${STORE}${name.replace('/', '+')}@${pin.version}/node_modules/${name}`
  const dir = `${SOURCE}/${key}`
  if (!manifests.has(`${key}/`)) {
    log(`Verifying ${name}@${pin.version}`)
    const data = await download(pin)
    await command(vm, 'mkdir', ['-p', dir])
    await command(vm, 'tar', ['-xzf', '-', '-C', dir, '--strip-components=1'], data)
    const manifest = fields(parse(await command(vm, 'cat', [`${dir}/package.json`])))
    if (manifest.get('name') !== name || manifest.get('version') !== pin.version) {
      throw new Error(`The tarball for ${name}@${pin.version} has a different identity.`)
    }
    manifests.set(`${key}/`, manifest)
  }
  if (!directory.startsWith(STORE)) {
    src.writeLink(`${directory}node_modules/${name}`, dir)
    return
  }
  const target = `${SOURCE}/${directory}node_modules/${name}`
  await command(vm, 'mkdir', ['-p', target.slice(0, target.lastIndexOf('/'))])
  await command(vm, 'ln', ['-s', dir, target])
}

export async function buildJS(
  files: Files,
  entry: string,
  log: (message: string) => void,
): Promise<Uint8Array<ArrayBuffer>> {
  const { entries, aliases, groups, manifests, browser } = javascriptPlan(files, entry, log)
  const locks = lockedPackages(files)
  log(`Building ${entries.join(', ')} in the offline Linux guest`)
  const src = new MemoryFs()
  for (const [path, data] of files) {
    src.writeFile(path, sourceBytes(data, browser.get(path)))
  }
  const binary = await download(compiler)
  const vm = await createKernel({
    kernel: new URL('unkernel.wasm', location.href).href,
    memoryMiB: 1024,
    mounts: { [SOURCE]: { fs: src, readOnly: true } },
  })
  const installed = new Set<string>()

  // Let esbuild discover reachable imports, including conditional exports. Only
  // a declared, unresolved npm import can authorize another registry fetch.
  async function bundle(args: string[]): Promise<void> {
    const result = await vm.exec(
      '/tmp/package/bin/esbuild',
      [
        ...args,
        ...aliases,
        '--bundle',
        '--target=es2022',
        '--log-limit=0',
        '--color=false',
        '--sourcemap',
      ],
      { cwd: SOURCE },
    )
    if (result.exitCode === 0) {
      return
    }
    const pending = missingPackages(result.stderr, manifests, installed)
    if (pending.size === 0) {
      throw new Error(result.stderr || 'esbuild exited without a bundle.')
    }
    // The guest must finish extracting a package before a second importer links it.
    for (const [key, { name, directory, spec }] of pending) {
      // oxlint-disable-next-line no-await-in-loop -- limit memory usage in a browser tab.
      const pin = await resolvePackage(locks, name, spec)
      // oxlint-disable-next-line no-await-in-loop -- serialize writes to the guest store.
      await install(vm, name, directory, src, pin, manifests, log)
      installed.add(key)
    }
    await bundle(args)
  }

  try {
    await command(vm, 'tar', ['-xzf', '-', '-C', '/tmp', 'package/bin/esbuild'], binary)
    for (const [format, paths] of groups) {
      // oxlint-disable-next-line no-await-in-loop -- both groups share the guest store.
      await bundle([
        ...paths,
        '--platform=node',
        `--format=${format}`,
        `--out-extension:.js=.${format === 'esm' ? 'mjs' : 'cjs'}`,
        '--outbase=.',
        `--outdir=${OUT}`,
      ])
    }
    for (const [input, { output, name }] of browser) {
      // oxlint-disable-next-line no-await-in-loop -- each browser bundle has its own output name.
      await bundle([
        `./${input}`,
        '--platform=browser',
        '--format=iife',
        '--minify',
        ...(name === undefined ? [] : [`--global-name=${name}`]),
        `--outfile=${OUT}/${output}`,
      ])
    }
    const tar = await vm.exec('tar', ['-cf', '-', '.'], { cwd: OUT, encoding: 'buffer' })
    if (tar.exitCode !== 0 || tar.stdout.length === 0) {
      throw new Error('Could not package the JavaScript bundles.')
    }
    return tar.stdout.slice()
  } finally {
    await vm.stop()
  }
}
