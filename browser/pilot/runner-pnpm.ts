import { createKernel, fetchRoutes, MemoryFs, PtyError } from 'unkernel/web'

import { fields, optional, parse, string } from '../../shared/json.ts'
import { download } from './inputs.ts'
import { PACKAGE, registryPin, resolvePackage } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { unpackPackage } from './npm-archive.ts'
import { pnpmTool, pnpmVersion } from './pnpm-tool.ts'
import { runnerBundleFiles } from './production-files.ts'
import { guestRegistry, runnerRegistry } from './runner-registry.ts'
import type { RunnerMessage, RunnerStep, InstallRequest, Installed } from './runner-worker.ts'

export interface RunnerPnpm {
  version: string
  packages: string[]
  workdir: string
  overrides?: string
  global?: boolean
  standalone?: boolean
}

const versionPattern = /^\d+\.\d+\.\d+$/u
const rangePattern = /^[~^]?[a-z\d][a-z\d.+-]*$/iu
const workdirPattern = /^\/(?:[\w+-][\w.+-]*(?:\/[\w+-][\w.+-]*)*)?$/u
const overrides = /^overrides:[ \t]*\r?\n(?:[ \t][^\n]*(?:\n|$)|\r?\n)*/mu
const newline = /\r?\n/u
const bareReturn = /\r(?!\n)/u
const mapping = /^ +['"]?[@\w.\-+/>= <^~]+['"]?: +['"]?[~^]?[\da-zA-Z.+-]+['"]? *$/u
const unsafePath = /[\p{Cc}\\]/u
const optionalTool = '@pnpm/exe.linux-x64-musl'

const scripts = (suffix: string) => [
  '(',
  '-name',
  `*.js${suffix}`,
  '-o',
  '-name',
  `*.[cm]js${suffix}`,
  ')',
]
const scriptMarkers = [...scripts(''), '-exec', 'grep', '-qF', 'node_modules/', '{}', ';']
const mapMarkers = [
  ...scripts('.map'),
  '-exec',
  'grep',
  '-qF',
  '-e',
  'node_modules',
  '-e',
  String.raw`\u`,
  '{}',
  ';',
]

// Select only the top-level overrides copied to a fresh runner workspace.
// Do not expose repository .npmrc, pnpm hooks, registries or other settings.
export function runnerWorkspace(bytes: Uint8Array): string {
  const block = overrides.exec(new TextDecoder().decode(bytes))?.[0]
  if (
    block === undefined ||
    block.length > 64 * 1024 ||
    bareReturn.test(block) ||
    block
      .split(newline)
      .slice(1)
      .some(
        (line) => line.trim() !== '' && !line.trimStart().startsWith('#') && !mapping.test(line),
      )
  ) {
    throw new Error('Unsupported pnpm runner overrides.')
  }
  return block
}

function specifier(value: string) {
  const position = value.lastIndexOf('@')
  return (
    value.length < 300 &&
    (position <= 0
      ? PACKAGE.test(value)
      : PACKAGE.test(value.slice(0, position)) && rangePattern.test(value.slice(position + 1)))
  )
}

// npm install -g on the target adds the published distribution and its
// platform-specific optional package. The arm64 tool used to resolve packages
// in the guest is never included in the target inventory.
async function globalPnpm(inputs: MemoryFs, version: string) {
  async function add(name: string, id: string, target: string) {
    if (!versionPattern.test(id)) {
      throw new Error('Expected an exact pnpm runner release.')
    }
    const response = await fetch(`https://registry.npmjs.org/${name}/${id}`, {
      credentials: 'omit',
      redirect: 'error',
    })
    if (!response.ok) {
      throw new Error(`Could not read ${name} version ${id} from npm.`)
    }
    const release = fields(parse(await response.text()))
    if (release.get('name') !== name || release.get('version') !== id) {
      throw new Error('Unexpected global pnpm runner release.')
    }
    const hash = string(fields(release.get('dist')).get('integrity'))
    inputs.writeFile(target, await download(registryPin(name, id, hash)))
    return release
  }
  const main = await add('pnpm', version, 'global')
  const target = optional(main.get('optionalDependencies'), fields)?.get(optionalTool)
  if (target !== undefined) {
    await add(optionalTool, string(target), 'optional')
  }
}

const setup = `
tar -xzf /archives/libs -C /
ln -s /archives/pnpm/pnpm /bin/pnpm
mkdir -p "$1"
echo '{}' > "$1/package.json"
if [ -f /archives/overrides ]; then cp /archives/overrides "$1/pnpm-workspace.yaml"; fi
if [ -f /archives/global ]; then
  root=/tmp/root/usr/local/lib/node_modules/pnpm
  mkdir -p "$root"
  tar -xzf /archives/global -C "$root" --strip-components=1
  if [ -f /archives/optional ]; then
    root="$root/node_modules/${optionalTool}"
    mkdir -p "$root"
    tar -xzf /archives/optional -C "$root" --strip-components=1
  fi
fi
`

// A stopped guest can retain its Wasm heap until the worker is collected.
// Release each guest before allocating the next guest or scanning its output.
async function runStep(request: RunnerStep, log: BuildLog) {
  const worker = new Worker(new URL('runner-worker.js', location.href), { type: 'module' })
  const result = Promise.withResolvers<Map<string, Uint8Array> | Installed>()
  const deadline =
    'timeout' in request
      ? setTimeout(() => {
          result.reject(new Error('The Next.js trace reached its time limit.'))
        }, request.timeout)
      : undefined
  try {
    worker.addEventListener('error', (event) => {
      result.reject(new Error(event.message || 'The runner worker stopped.'))
    })
    worker.addEventListener('message', ({ data }: MessageEvent<RunnerMessage>) => {
      if ('error' in data) {
        result.reject(new Error(data.error))
      } else if ('log' in data) {
        log(data.log, data.percent)
      } else {
        result.resolve(data.output)
      }
    })
    const transfer =
      'plan' in request && request.tool.buffer instanceof ArrayBuffer ? [request.tool.buffer] : []
    worker.postMessage(request, transfer)
    return await result.promise
  } finally {
    clearTimeout(deadline)
    worker.terminate()
  }
}

/** Read manifests from a standalone copy and any separate runner install.
 * Both workspaces stay isolated from project scripts and lifecycle hooks. */
export async function runnerPnpm(
  plan: RunnerPnpm,
  files: ReadonlyMap<string, Uint8Array>,
  log: BuildLog,
): Promise<Installed> {
  const onlyTrace = plan.packages.length === 0
  if (
    (!versionPattern.test(plan.version) && !(onlyTrace && plan.version === 'latest')) ||
    !workdirPattern.test(plan.workdir) ||
    (onlyTrace &&
      (plan.standalone !== true || plan.global === true || plan.overrides !== undefined)) ||
    plan.packages.length > 64 ||
    !plan.packages.every(specifier)
  ) {
    throw new Error('Unsupported runner package arguments.')
  }
  let workspace: string | undefined
  if (plan.overrides !== undefined) {
    const bytes = files.get(plan.overrides)
    if (!bytes) {
      throw new Error('Missing pnpm runner overrides.')
    }
    workspace = runnerWorkspace(bytes)
  }
  const requested = onlyTrace ? (pnpmVersion(files) ?? plan.version) : plan.version
  const version =
    requested === 'latest' ? (await resolvePackage(new Map(), 'pnpm', 'latest')).version : requested
  log(
    onlyTrace
      ? `Tracing the standalone server with pnpm ${version}`
      : `Installing final-stage dependencies with pnpm ${version} for Linux x64 musl`,
  )
  const tool = await pnpmTool(version)
  let trace = new Map<string, Uint8Array>()
  if (plan.standalone === true) {
    try {
      // Leave room for the original runner install, base and scanner within
      // the automatic build's ten-minute deadline.
      const remaining = Math.floor((onlyTrace ? 500_000 : 390_000) - performance.now())
      if (remaining < 1) {
        throw new Error('Insufficient time remaining for the optional trace.')
      }
      const output = await runStep({ files, tool, timeout: remaining }, log)
      if (!(output instanceof Map)) {
        throw new TypeError('Invalid standalone trace.')
      }
      trace = output
      log(`Collected ${String(output.size)} files from Next.js traces`, 59)
    } catch (error) {
      if (onlyTrace) {
        throw error
      }
      log(`Standalone trace unavailable. ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  const installed = await runStep({ plan, workspace, trace, tool }, log)
  if (installed instanceof Map) {
    throw new TypeError('Invalid runner archive.')
  }
  return installed
}

export async function installRunner(
  { plan, workspace, trace, tool }: InstallRequest,
  log: BuildLog,
): Promise<Installed> {
  const onlyTrace = plan.packages.length === 0
  const dir = plan.workdir === '/' ? '' : plan.workdir
  const inputs = new MemoryFs()
  const copied: string[] = []
  if (workspace !== undefined) {
    inputs.writeFile('overrides', workspace)
  }
  for (const [path, content] of trace) {
    copied.push(`${dir}/${path}`.slice(1))
    inputs.writeFile(onlyTrace ? `root${dir}/${path}` : `trace/${path}`, content)
  }
  if (!onlyTrace) {
    if (plan.global === true) {
      await globalPnpm(inputs, plan.version)
    }
    const libraries = await fetch('./runtime-libs.tar.gz')
    if (!libraries.ok) {
      throw new Error('Could not load the guest runtime libraries.')
    }
    inputs.writeFile('libs', new Uint8Array(await libraries.arrayBuffer()))
    await unpackPackage(tool, ['pnpm'], inputs)
  }
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    ...(onlyTrace ? {} : { net: fetchRoutes(undefined, { 'npm.invalid': runnerRegistry(log) }) }),
    memoryMiB: onlyTrace ? 256 : 1280,
    mounts: { '/archives': { fs: inputs, readOnly: true } },
  })
  try {
    const root = onlyTrace ? '/archives/root' : '/tmp/root'
    if (!onlyTrace) {
      const cwd = `${root}${dir}`
      const prepared = await vm.exec('sh', ['-ec', setup, 'runner', cwd])
      if (prepared.exitCode !== 0) {
        throw new Error(prepared.stderr || 'Could not prepare pnpm runner.')
      }
      for (const file of ['libs', 'global', 'optional']) {
        inputs.rm(file, { force: true })
      }
      log(`Resolving ${String(plan.packages.length)} runner dependencies in the isolated guest`, 62)
      const result = await vm.exec(
        '/bin/pnpm',
        [
          'add',
          '--ignore-scripts',
          '--os=linux',
          '--cpu=x64',
          '--libc=musl',
          `--registry=${guestRegistry}`,
          '--config.network-concurrency=4',
          '--config.fetch-retries=0',
          '--config.fetch-timeout=120000',
          ...plan.packages,
        ],
        {
          cwd,
          env: {
            HOME: '/tmp',
            PATH: '/bin:/usr/bin',
            CI: 'true',
            NO_COLOR: '1',
            NODE_ENV: 'production',
            PNPM_CONFIG_PM_ON_FAIL: 'ignore',
          },
        },
      )
      if (result.exitCode !== 0) {
        throw new Error(`Runner install failed. ${(result.stdout + result.stderr).slice(-600)}`)
      }
      if (trace.size > 0) {
        const copy = await vm.exec('cp', ['-R', '/archives/trace/.', '.'], { cwd })
        if (copy.exitCode !== 0) {
          throw new Error(copy.stderr || 'Could not copy standalone manifests.')
        }
      }
    }
    const options = { cwd: root, maxBuffer: 2 * 1024 ** 2 }
    const find = async (args: string[]) => {
      const found = await vm.exec('find', ['.', '-type', 'f', ...args, '-print0'], options)
      if (found.exitCode !== 0) {
        throw new Error('Could not list runner files.')
      }
      return found.stdout.split('\0').filter(Boolean)
    }
    const archive = async (includeScripts: boolean) => {
      const regular = await find(includeScripts ? [] : ['-name', 'package.json'])
      // The empty workspace manifest only seeds the install.
      const paths = regular.filter(
        (path) =>
          path.endsWith('/package.json') && (copied.length > 0 || path !== `.${dir}/package.json`),
      )
      paths.push(
        ...copied.filter((file) => !file.endsWith('/package.json')).map((file) => `./${file}`),
      )
      if (includeScripts) {
        const marked = await find(['(', ...scriptMarkers, '-o', ...mapMarkers, ')'])
        paths.push(...runnerBundleFiles(regular, new Set(marked)))
      }
      paths.sort()
      if (paths.length === 0 || paths.some((path) => unsafePath.test(path))) {
        throw new Error('Invalid runner file list.')
      }
      if (paths.length > 10000) {
        return null
      }
      log(`Scanning ${String(paths.length)} runner files`, 67)
      return await vm.exec('tar', ['-cf', '-', '-T', '-'], {
        cwd: root,
        input: `${paths.join('\n')}\n`,
        encoding: 'buffer',
        maxBuffer: 32 * 1024 ** 2,
      })
    }
    const withScripts = onlyTrace
      ? undefined
      : await archive(true).catch((error: unknown) => {
          if (error instanceof PtyError && error.code === 'ENOBUFS') {
            return null
          }
          throw error
        })
    const tar = withScripts ?? (await archive(false))
    if (
      tar?.exitCode !== 0 ||
      tar.stdout.length === 0 ||
      !(tar.stdout.buffer instanceof ArrayBuffer)
    ) {
      throw new Error('Could not archive runner files.')
    }
    return {
      bytes: new Uint8Array(tar.stdout.buffer, tar.stdout.byteOffset, tar.stdout.byteLength),
      copied,
      bundlesOmitted: !onlyTrace && !withScripts,
    }
  } finally {
    await vm.stop()
  }
}
