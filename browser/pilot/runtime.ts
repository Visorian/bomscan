import { createKernel, MemoryFs } from 'unkernel/web'
import type { KernelHandle } from 'unkernel/web'

import { array, boolean, fields, number, string } from '../../shared/json.ts'
import { distrolessBase, staticTarget } from './distroless.ts'
import { sha256 } from './inputs.ts'
import type { BuildLog } from './messages.ts'
import { dockerLibraryReport } from './nginx-report.ts'
import { alpinePackages } from './nginx.ts'
import { officialImage } from './official.ts'
import type { RuntimeDownload } from './runtime-downloads.ts'

const limit = 192 * 1024 ** 2
// Few Alpine mirrors allow browsers to read their files. The guest's apk
// verifies the signed indexes and packages from either one.
const mirrors = ['https://mirror.tux.si/alpine/', 'https://mirrors.sdu.edu.cn/alpine/']
const repository =
  /^https:\/\/(?:cdn\.alpinelinux\.org|dl-cdn\.alpinelinux\.org\/alpine)\/(v\d+\.\d+|edge)\/(main|community)$/u
const packagePath = /^\/inputs\/((?:main|community)\/x86_64\/([a-zA-Z0-9][\w.+-]*)\.apk)$/u
const certificates = /^ca-certificates-([0-9][0-9.]*-r[0-9]+)$/mu
const upgrade = /^\( *\d+\/\d+\) Upgrading ([\w.+-]+) \(\S+ -> ([\w.+-]+)\)$/gmu
const upgradeFile = /^([a-z0-9][\w.+-]*)\.(?:X[\da-f]+|Q1[\w+/]+=*)\.post-upgrade$/gmu
const systemGroup = /(?:^|\n)addgroup -S ([a-z_][a-z0-9_-]{0,30}) 2>\/dev\/null\n/u

export interface RuntimePlan {
  base: string
  inventoryOnly?: boolean
  implicitOutput?: boolean
  defaultMake?: boolean
  makeOutput?: string
  sourcePaths?: string[]
  checkScript?: string
  copyContext?: string
  copyBinary?: string
  builder?: string
  builderStage?: number
  builderCommand?: number
  workDir?: string
  makeTarget?: string
  buildArgs?: string[]
  context?: boolean
  binary: string
  capability?: string
  files?: { source: string; path: string }[]
  packages: string[]
  upgrade: boolean
  installBeforeCopy?: boolean
  updateCertificates?: boolean
  links: { path: string; target: string }[]
  downloads?: RuntimeDownload[]
}
export function runtimePlan(hint: ReadonlyMap<string, unknown>): RuntimePlan {
  const plan: RuntimePlan = {
    base: string(hint.get('base')),
    ...(hint.has('inventoryOnly') ? { inventoryOnly: boolean(hint.get('inventoryOnly')) } : {}),
    ...(hint.has('implicitOutput') ? { implicitOutput: boolean(hint.get('implicitOutput')) } : {}),
    ...(hint.has('defaultMake') ? { defaultMake: boolean(hint.get('defaultMake')) } : {}),
    ...(hint.has('makeOutput') ? { makeOutput: string(hint.get('makeOutput')) } : {}),
    ...(hint.has('sourcePaths')
      ? { sourcePaths: array(hint.get('sourcePaths')).map((path) => string(path)) }
      : {}),
    ...(hint.has('checkScript') ? { checkScript: string(hint.get('checkScript')) } : {}),
    ...(hint.has('copyContext') ? { copyContext: string(hint.get('copyContext')) } : {}),
    ...(hint.has('copyBinary') ? { copyBinary: string(hint.get('copyBinary')) } : {}),
    ...(hint.has('builder') ? { builder: string(hint.get('builder')) } : {}),
    ...(hint.has('builderStage') ? { builderStage: number(hint.get('builderStage')) } : {}),
    ...(hint.has('builderCommand') ? { builderCommand: number(hint.get('builderCommand')) } : {}),
    ...(hint.has('workDir') ? { workDir: string(hint.get('workDir')) } : {}),
    ...(hint.has('makeTarget') ? { makeTarget: string(hint.get('makeTarget')) } : {}),
    ...(hint.has('buildArgs')
      ? { buildArgs: array(hint.get('buildArgs')).map((arg) => string(arg)) }
      : {}),
    ...(hint.has('context') ? { context: boolean(hint.get('context')) } : {}),
    binary: string(hint.get('binary')),
    ...(hint.has('capability') ? { capability: string(hint.get('capability')) } : {}),
    packages: array(hint.get('packages')).map((item) => string(item)),
    upgrade: boolean(hint.get('upgrade')),
    ...(hint.has('installBeforeCopy')
      ? { installBeforeCopy: boolean(hint.get('installBeforeCopy')) }
      : {}),
    ...(hint.has('updateCertificates')
      ? { updateCertificates: boolean(hint.get('updateCertificates')) }
      : {}),
    links: array(hint.get('links')).map((item) => {
      const link = fields(item)
      return { path: string(link.get('path')), target: string(link.get('target')) }
    }),
  }
  if (hint.has('files')) {
    plan.files = array(hint.get('files')).map((item) => {
      const file = fields(item)
      return { source: string(file.get('source')), path: string(file.get('path')) }
    })
  }
  if (hint.has('downloads')) {
    plan.downloads = array(hint.get('downloads')).map((item) => {
      const entry = fields(item)
      const url = string(entry.get('url'))
      const path = string(entry.get('path'))
      return entry.has('executable')
        ? { url, path, executable: boolean(entry.get('executable')) }
        : { url, path }
    })
  }
  // Refuse an incomplete runtime scan before running any scripts or compiler jobs.
  if (plan.base.startsWith('gcr.io/distroless/')) {
    staticTarget(plan)
  }
  return plan
}

// The upstream root determines the release. Never fetch a URL supplied by a
// project, repository file or package-manager diagnostic.
export function alpineRepositories(text: string): Map<string, string> {
  const roots = new Map<string, string>()
  for (const line of text.trim().split('\n')) {
    if (!line || line.startsWith('#')) {
      continue
    }
    const [, release, name] = repository.exec(line) ?? []
    if (name === undefined || release === undefined || roots.has(name)) {
      throw new Error('Unsupported Alpine package repository.')
    }
    roots.set(name, release)
  }
  if (roots.size === 0) {
    throw new Error('Missing Alpine package repositories.')
  }
  return roots
}

export function alpineFiles(list: string, installed: string): Set<string> {
  const skip = new Set(installed.split('\n'))
  const files = new Set<string>()
  for (const line of list.trim().split('\n')) {
    const [, path, id] = packagePath.exec(line) ?? []
    if (path === undefined || id === undefined || files.size >= 256) {
      throw new Error('Unsupported Alpine package selection.')
    }
    if (!skip.has(id)) {
      files.add(path)
    }
  }
  return files
}

// Only recognize an unconditional trailing pair of system-account declarations.
// The package's script itself never runs.
export function upgradeAccount(script: string): string | undefined {
  const group = systemGroup.exec(script)
  const user = group?.[1]
  if (!group || user === undefined) {
    return undefined
  }
  const add = `adduser -S -D -H -h /dev/null -s /sbin/nologin -G ${user} -g ${user} ${user} 2>/dev/null`
  return script.slice(group.index + group[0].length).trimEnd() === `${add}\n\nexit 0`
    ? user
    : undefined
}

// Use the ARM applets in the separate tool root to allocate IDs and preserve
// the same account database modes and backups as Alpine.
const addAccount = `
cd /tmp/root/etc
if grep -q "^$1:" passwd group; then exit 0; fi
cp -a passwd group shadow /tmp/tools/etc/
chroot /tmp/tools /bin/busybox addgroup -S "$1"
chroot /tmp/tools /bin/busybox adduser -S -D -H -h /dev/null -s /sbin/nologin -G "$1" -g "$1" "$1"
cd /tmp/tools/etc
cp -a passwd group shadow passwd- group- shadow- /tmp/root/etc/
`

async function upgradeAccounts(vm: KernelHandle, changes: string) {
  const upgraded = new Set(
    Array.from(
      changes.matchAll(upgrade),
      ([, name, version]) => `${string(name)}-${string(version)}`,
    ),
  )
  if (upgraded.size === 0) {
    return
  }
  // apk-tools 2 uses scripts.tar with base64 checksums. Version 3 uses
  // scripts.tar.gz with hexadecimal checksums. Guest tar detects compression.
  const db = '/tmp/root/lib/apk/db'
  const name = (await command(vm, 'ls', ['-1', db]))
    .split('\n')
    .find((entry) => entry === 'scripts.tar' || entry === 'scripts.tar.gz')
  if (name === undefined) {
    return
  }
  const archive = `${db}/${name}`
  const scripts = await command(vm, 'tar', ['-tf', archive])
  for (const [file, id] of scripts.matchAll(upgradeFile)) {
    if (!upgraded.has(string(id))) {
      continue
    }
    // oxlint-disable-next-line no-await-in-loop -- preserve account allocation order.
    const user = upgradeAccount(await command(vm, 'tar', ['-xOf', archive, file]))
    if (user !== undefined) {
      // oxlint-disable-next-line no-await-in-loop -- only one writer at a time.
      await command(vm, 'sh', ['-ec', addAccount, 'account', user])
    }
  }
}

async function command(vm: KernelHandle, name: string, args: string[]) {
  const result = await vm.exec(name, args)
  if (result.exitCode !== 0 || result.stderr.trim()) {
    throw new Error(result.stderr.slice(-800) || `Runtime step ${name} failed.`)
  }
  return result.stdout
}

const installedVersion = /^P:([^\n]+)\nV:([^\n]+)$/gmu

// A digest pin can refer to an older Alpine release than today's tag.
// Only use a minirootfs whose installed package set matches the report.
export function verifyAlpineSet(
  database: string,
  packages: { name: string; version: string }[],
): void {
  const expected = new Map(packages.map((pkg) => [pkg.name, pkg.version]))
  for (const [, name = '', version = ''] of database.matchAll(installedVersion)) {
    if (expected.get(name) !== version) {
      throw new Error(`Unexpected Alpine package ${name} ${version}.`)
    }
    expected.delete(name)
  }
  if (expected.size > 0) {
    throw new Error('Alpine installation does not match the Docker Library package list.')
  }
}

async function alpineFile(path: string, cache: RequestCache = 'default') {
  let reason = 'network error'
  for (const mirror of mirrors) {
    try {
      // oxlint-disable-next-line no-await-in-loop -- only contact the next mirror after a failure.
      const response = await fetch(mirror + path, { cache, credentials: 'omit', redirect: 'error' })
      if (response.ok && response.body) {
        return response
      }
      reason = `HTTP ${String(response.status)}`
    } catch (error) {
      if (!(error instanceof TypeError)) {
        throw error
      }
    }
  }
  throw new Error(`Could not download ${path} (${reason}).`)
}

async function miniRoot(version: string, arch: 'x86_64' | 'aarch64', log: BuildLog) {
  const branch = version.slice(0, version.lastIndexOf('.'))
  const file = `alpine-minirootfs-${version}-${arch}.tar.gz`
  const path = `v${branch}/releases/${arch}/${file}`
  const [tar, sum] = await Promise.all([alpineFile(path), alpineFile(`${path}.sha256`)])
  if (Number(tar.headers.get('content-length')) > limit) {
    throw new Error(`Cannot retrieve the Alpine ${version} release for ${arch}.`)
  }
  const bytes = new Uint8Array(await tar.arrayBuffer())
  const digest = await sha256(bytes)
  if (bytes.length > limit || (await sum.text()).trim() !== `${digest}  ${file}`) {
    throw new Error(`Integrity check failed for ${file}.`)
  }
  log(`${tar.url} · sha256:${digest}`)
  return bytes
}

async function officialLayer(base: string, arch: 'amd64' | 'arm64v8', log: BuildLog) {
  const { layers, source } = await officialImage(base, arch)
  const [layer] = layers
  if (layers.length !== 1 || !layer) {
    throw new Error('Runtime assembly requires a single filesystem layer.')
  }
  log(`Reading ${source}`)
  return layer
}

async function unpack(
  inputs: MemoryFs,
  vm: KernelHandle,
  layer: Uint8Array,
  destination: 'root' | 'tools',
) {
  inputs.writeFile(destination, layer)
  await command(vm, 'tar', ['-xzf', `/inputs/${destination}`, '-C', `/tmp/${destination}`])
}

export interface RuntimeBase {
  layer: Uint8Array
  alpine?: ReturnType<typeof alpinePackages>
}

/** Downloading the target's base needs no guest and can overlap the build. */
export async function loadBase(
  base: string,
  inventoryOnly: boolean,
  log: BuildLog,
): Promise<RuntimeBase> {
  if (!inventoryOnly || !base.startsWith('alpine')) {
    return { layer: await officialLayer(base, 'amd64', log) }
  }
  const report = await dockerLibraryReport(base, log)
  if (report.image !== 'alpine') {
    throw new Error('Expected an Alpine runtime.')
  }
  const alpine = alpinePackages(report.local, report.amd64)
  return { layer: await miniRoot(alpine.version, 'x86_64', log), alpine }
}

async function unpackBase(inputs: MemoryFs, vm: KernelHandle, base: RuntimeBase) {
  await unpack(inputs, vm, base.layer, 'root')
  if (base.alpine) {
    verifyAlpineSet(
      await command(vm, 'cat', ['/tmp/root/lib/apk/db/installed']),
      base.alpine.packages,
    )
  }
  return base.alpine?.version
}

// apk runs in a separate offline ARM guest against the amd64 root. Its signed
// indexes select the archives. The same apk verifies them on installation.
async function install(
  vm: KernelHandle,
  inputs: MemoryFs,
  plan: Pick<RuntimePlan, 'base' | 'packages' | 'upgrade' | 'updateCertificates'>,
  log: BuildLog,
  rootVersion?: string,
) {
  const roots = alpineRepositories(await command(vm, 'cat', ['/tmp/root/etc/apk/repositories']))
  let total = 0
  async function fetchFile(path: string) {
    const release = roots.get(path.slice(0, path.indexOf('/')))
    if (release === undefined) {
      throw new Error('Unknown Alpine package repository.')
    }
    const index = path.endsWith('/APKINDEX.tar.gz')
    const response = await alpineFile(`${release}/${path}`, index ? 'no-cache' : 'default')
    const chunks: Uint8Array<ArrayBuffer>[] = []
    for await (const chunk of response.body ?? []) {
      total += chunk.length
      if (total > limit) {
        throw new Error('Alpine package downloads exceed 192 MiB.')
      }
      chunks.push(chunk)
    }
    const bytes = new Uint8Array(await new Blob(chunks).arrayBuffer())
    if (index) {
      log(`${response.url} · sha256:${await sha256(bytes)}`)
    }
    inputs.writeFile(path, bytes)
  }

  const repositories = [...roots.keys()]
  log('Reading Alpine indexes for the runtime', 72)
  async function tools() {
    const layer = await (rootVersion === undefined
      ? officialLayer(plan.base, 'arm64v8', log)
      : miniRoot(rootVersion, 'aarch64', log))
    await unpack(inputs, vm, layer, 'tools')
  }
  await Promise.all([
    tools(),
    ...repositories.map(async (repo) => {
      await fetchFile(`${repo}/x86_64/APKINDEX.tar.gz`)
    }),
  ])
  async function apk(root: 'root' | 'tools', ...args: string[]) {
    const sources = root === 'tools' ? ['main'] : repositories
    return await command(vm, '/tmp/tools/lib/ld-musl-aarch64.so.1', [
      '--library-path',
      '/tmp/tools/lib:/tmp/tools/usr/lib',
      '/tmp/tools/sbin/apk',
      '--root',
      `/tmp/${root}`,
      '--arch',
      root === 'tools' ? 'aarch64' : 'x86_64',
      '--no-network',
      '--no-cache',
      '--repositories-file',
      '/dev/null',
      ...sources.flatMap((repo) => ['--repository', `/inputs/${repo}`]),
      ...args,
    ])
  }
  const selected = await apk(
    'root',
    'fetch',
    '--simulate',
    '--url',
    '--recursive',
    ...(plan.upgrade ? ['--world'] : []),
    ...plan.packages,
  )
  const files = alpineFiles(selected, await apk('root', 'info', '-v'))
  log(`Fetching ${String(files.size)} Alpine packages for the offline guest`, 74)
  const queue = files.values()
  let downloaded = 0
  async function worker() {
    for (const file of queue) {
      // oxlint-disable-next-line no-await-in-loop -- bound concurrent package downloads.
      await fetchFile(file)
      downloaded++
      log(
        `Downloaded ${String(downloaded)} / ${String(files.size)} Alpine packages`,
        74 + (3 * downloaded) / files.size,
      )
    }
  }
  await Promise.all(Array.from({ length: Math.min(files.size, 6) }, worker))
  if (plan.upgrade) {
    // Install apk-tools alongside the other upgrades. An early self-upgrade
    // would re-exec the target's amd64 apk in the ARM guest.
    const changes = await apk('root', 'upgrade', '--no-scripts', '--no-self-upgrade')
    log(changes.trim())
    await upgradeAccounts(vm, changes)
  }
  if (plan.packages.length > 0) {
    log((await apk('root', 'add', '--no-scripts', ...plan.packages)).trim())
  }
  if (plan.updateCertificates === true) {
    // The target's updater is an amd64 ELF. Install its exact signed ARM
    // counterpart in the tools root, never executing scripts from the target.
    const version = certificates.exec(await apk('root', 'info', '-v'))?.[1]
    if (version === undefined) {
      throw new Error('Missing Alpine ca-certificates package version.')
    }
    log(`Updating certificate links with ca-certificates ${version}`, 78)
    await Promise.all([
      fetchFile('main/aarch64/APKINDEX.tar.gz'),
      fetchFile(`main/aarch64/ca-certificates-${version}.apk`),
    ])
    await apk('tools', 'add', '--no-scripts', `ca-certificates=${version}`)
    await command(vm, 'chroot', ['/tmp/tools', '/usr/sbin/update-ca-certificates'])
    await command(vm, 'cp', ['-a', '/tmp/tools/etc/ssl/certs/.', '/tmp/root/etc/ssl/certs/'])
  }
}

// Only validated absolute paths are passed as argv. Refuse writes through
// symlinks in the base, even inside the throwaway guest.
const copy = `
cd /tmp/root
operation=$1
shift
while [ "$#" -gt 0 ]; do
  path=.$1
  parent=\${path%/*}
  while [ "$parent" != "." ]; do
    test ! -L "$parent"
    parent=\${parent%/*}
  done
  rm -f "$path"
  if [ "$operation" = copy ]; then
    mkdir -p "\${path%/*}"
    cp "/inputs/$2" "$path"
    chmod "$3" "$path"
    shift 3
  else
    ln -s "$operation" "$path"
    shift
  fi
done
`

async function runtimeArchive(inputs: MemoryFs, populate: (vm: KernelHandle) => Promise<void>) {
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    memoryMiB: 1024,
    mounts: { '/inputs': { fs: inputs, readOnly: true } },
  })
  try {
    await command(vm, 'mkdir', ['-p', '/tmp/root', '/tmp/tools'])
    await populate(vm)
    const packed = await vm.exec('tar', ['-cf', '-', '-C', '/tmp/root', '.'], {
      encoding: 'buffer',
      maxBuffer: limit,
    })
    if (
      packed.exitCode !== 0 ||
      packed.stdout.length === 0 ||
      packed.stderr.length > 0 ||
      !(packed.stdout.buffer instanceof ArrayBuffer)
    ) {
      throw new Error('Could not export the runtime filesystem.')
    }
    return new Uint8Array(packed.stdout.buffer, packed.stdout.byteOffset, packed.stdout.byteLength)
  } finally {
    await vm.stop()
  }
}

export async function assembleAlpine(
  base: string,
  packages: string[],
  log: BuildLog,
  populate: (vm: KernelHandle, inputs: MemoryFs) => Promise<void>,
  options?: { upgrade?: boolean; inventoryOnly?: boolean },
): Promise<Uint8Array<ArrayBuffer>> {
  const shouldUpgrade = options?.upgrade === true
  const inputs = new MemoryFs()
  return await runtimeArchive(inputs, async (vm) => {
    const layer = await loadBase(base, options?.inventoryOnly === true, log)
    const version = await unpackBase(inputs, vm, layer)
    if (shouldUpgrade || packages.length > 0) {
      await install(vm, inputs, { base, packages, upgrade: shouldUpgrade }, log, version)
    }
    await populate(vm, inputs)
  })
}

interface RuntimeContext {
  files: ReadonlyMap<string, Uint8Array>
  executables: ReadonlySet<string>
}

async function copyContext(
  vm: KernelHandle,
  inputs: MemoryFs,
  destination: string,
  context: RuntimeContext,
) {
  for (const [path, bytes] of context.files) {
    inputs.writeFile(`source/${path}`, bytes.slice(), {
      mode: context.executables.has(path) ? 0o755 : 0o644,
    })
  }
  // Only copy an entire tree to a new directory. Neither the destination
  // nor any of its parents may be a symlink supplied by the base.
  await command(vm, 'sh', [
    '-ec',
    `
cd /tmp/root
dir=.$1
test ! -e "$dir"
while [ "$dir" != "." ]; do
  test ! -L "$dir"
  dir=\${dir%/*}
done
mkdir -p ".$1"
cp -a /inputs/source/. ".$1/"
`,
    'context',
    destination,
  ])
}

export async function assembleRuntime(
  plan: RuntimePlan,
  data: Uint8Array<ArrayBuffer>,
  log: BuildLog,
  context?: RuntimeContext,
  downloads?: ReadonlyMap<string, Uint8Array<ArrayBuffer>>,
  base?: Promise<RuntimeBase>,
): Promise<Uint8Array<ArrayBuffer>> {
  const inputs = new MemoryFs()
  inputs.writeFile('executable', data)
  const copies = [plan.binary, 'executable', '755']
  if (plan.copyBinary !== undefined) {
    copies.push(plan.copyBinary, 'executable', '755')
  }
  for (const { source, path } of plan.files ?? []) {
    const file = context?.files.get(source)
    if (!file) {
      throw new Error(`Missing runtime file ${source}.`)
    }
    const key = `input-${String(copies.length)}`
    inputs.writeFile(key, file)
    copies.push(path, key, context?.executables.has(source) === true ? '755' : '644')
  }
  for (const { path, executable } of plan.downloads ?? []) {
    const file = downloads?.get(path)
    if (!file) {
      throw new Error(`Missing downloaded runtime file ${path}.`)
    }
    const key = `download-${String(copies.length)}`
    inputs.writeFile(key, file)
    copies.push(path, key, executable === true ? '755' : '644')
  }
  return await runtimeArchive(inputs, async (vm) => {
    let version: string | undefined
    if (plan.base.startsWith('gcr.io/distroless/')) {
      await distrolessBase(plan, inputs, vm, log)
    } else if (plan.base !== 'scratch') {
      version = await unpackBase(
        inputs,
        vm,
        await (base ?? loadBase(plan.base, plan.inventoryOnly === true, log)),
      )
    }
    if (plan.installBeforeCopy === true) {
      await install(vm, inputs, plan, log, version)
    }
    if (plan.copyContext !== undefined) {
      if (!context) {
        throw new Error('Missing source files for the runtime COPY.')
      }
      await copyContext(vm, inputs, plan.copyContext, context)
    }
    await command(vm, 'sh', ['-ec', copy, 'files', 'copy', ...copies])
    if (plan.installBeforeCopy !== true && (plan.upgrade || plan.packages.length > 0)) {
      await install(vm, inputs, plan, log, version)
    }
    if (plan.links.length > 0) {
      await command(vm, 'sh', [
        '-ec',
        copy,
        'links',
        plan.binary,
        ...plan.links.map((link) => link.path),
      ])
    }
  })
}
