import { createKernel, MemoryFs } from 'unkernel/web'
import type { KernelHandle } from 'unkernel/web'

import { array, boolean, fields, string } from '../../shared/json.ts'
import { distrolessBase, staticTarget } from './distroless.ts'
import { sha256 } from './inputs.ts'
import { officialImage } from './official.ts'

type Log = (message: string) => void
const limit = 192 * 1024 ** 2
const mirror = 'https://mirrors.sdu.edu.cn/alpine/'
const repository =
  /^https:\/\/(?:cdn\.alpinelinux\.org|dl-cdn\.alpinelinux\.org\/alpine)\/(v\d+\.\d+|edge)\/(main|community)$/u
const packagePath = /^\/inputs\/((?:main|community)\/x86_64\/([a-zA-Z0-9][\w.+-]*)\.apk)$/u

export interface RuntimePlan {
  base: string
  binary: string
  capability?: string
  files?: { source: string; path: string }[]
  packages: string[]
  upgrade: boolean
  links: { path: string; target: string }[]
}
export function runtimePlan(hint: ReadonlyMap<string, unknown>): RuntimePlan {
  const plan: RuntimePlan = {
    base: string(hint.get('base')),
    binary: string(hint.get('binary')),
    ...(hint.has('capability') ? { capability: string(hint.get('capability')) } : {}),
    packages: array(hint.get('packages')).map((item) => string(item)),
    upgrade: boolean(hint.get('upgrade')),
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

async function command(vm: KernelHandle, name: string, args: string[]) {
  const result = await vm.exec(name, args)
  if (result.exitCode !== 0 || result.stderr.trim()) {
    throw new Error(result.stderr.slice(-800) || `Runtime step ${name} failed.`)
  }
  return result.stdout
}

async function unpack(
  inputs: MemoryFs,
  vm: KernelHandle,
  base: string,
  destination: string,
  log: Log,
) {
  const arch = destination === 'tools' ? 'arm64v8' : 'amd64'
  const { layers, source } = await officialImage(base, arch)
  const [layer] = layers
  if (layers.length !== 1 || !layer) {
    throw new Error('Runtime assembly requires a single filesystem layer.')
  }
  log(`Reading ${source}`)
  inputs.writeFile(destination, layer)
  await command(vm, 'tar', ['-xzf', `/inputs/${destination}`, '-C', `/tmp/${destination}`])
}

// apk runs in a separate offline ARM guest against the amd64 root. Its signed
// indexes select the archives. The same apk verifies them on installation.
async function install(vm: KernelHandle, inputs: MemoryFs, plan: RuntimePlan, log: Log) {
  const roots = alpineRepositories(await command(vm, 'cat', ['/tmp/root/etc/apk/repositories']))
  let total = 0
  async function fetchFile(path: string) {
    const release = roots.get(path.slice(0, path.indexOf('/')))
    if (release === undefined) {
      throw new Error('Unknown Alpine package repository.')
    }
    const index = path.endsWith('/APKINDEX.tar.gz')
    const url = `${mirror}${release}/${path}`
    const response = await fetch(url, {
      cache: index ? 'no-cache' : 'default',
      credentials: 'omit',
      redirect: 'error',
    })
    if (!response.ok || !response.body) {
      throw new Error(`Could not download ${path} (HTTP ${String(response.status)}).`)
    }
    const chunks: Uint8Array<ArrayBuffer>[] = []
    for await (const chunk of response.body) {
      total += chunk.length
      if (total > limit) {
        throw new Error('Alpine package downloads exceed 192 MiB.')
      }
      chunks.push(chunk)
    }
    const bytes = new Uint8Array(await new Blob(chunks).arrayBuffer())
    if (index) {
      log(`${url} · sha256:${await sha256(bytes)}`)
    }
    inputs.writeFile(path, bytes)
  }

  const repositories = [...roots.keys()]
  log('Reading Alpine indexes for the runtime')
  await Promise.all([
    unpack(inputs, vm, plan.base, 'tools', log),
    ...repositories.map(async (repo) => {
      await fetchFile(`${repo}/x86_64/APKINDEX.tar.gz`)
    }),
  ])
  async function apk(...args: string[]) {
    return await command(vm, '/tmp/tools/lib/ld-musl-aarch64.so.1', [
      '--library-path',
      '/tmp/tools/lib:/tmp/tools/usr/lib',
      '/tmp/tools/sbin/apk',
      '--root',
      '/tmp/root',
      '--arch',
      'x86_64',
      '--no-network',
      '--no-cache',
      '--repositories-file',
      '/dev/null',
      ...repositories.flatMap((repo) => ['--repository', `/inputs/${repo}`]),
      ...args,
    ])
  }
  const selected = await apk(
    'fetch',
    '--simulate',
    '--url',
    '--recursive',
    ...(plan.upgrade ? ['--world'] : []),
    ...plan.packages,
  )
  const files = alpineFiles(selected, await apk('info', '-v'))
  log(`Fetching ${String(files.size)} Alpine packages for the offline guest`)
  const queue = files.values()
  async function worker() {
    for (const file of queue) {
      // oxlint-disable-next-line no-await-in-loop -- bound concurrent package downloads.
      await fetchFile(file)
    }
  }
  await Promise.all(Array.from({ length: Math.min(files.size, 6) }, worker))
  if (plan.upgrade) {
    log((await apk('upgrade', '--no-scripts')).trim())
  }
  if (plan.packages.length > 0) {
    log((await apk('add', '--no-scripts', ...plan.packages)).trim())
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

export async function assembleRuntime(
  plan: RuntimePlan,
  data: Uint8Array<ArrayBuffer>,
  log: Log,
  context?: { files: ReadonlyMap<string, Uint8Array>; executables: ReadonlySet<string> },
): Promise<Uint8Array<ArrayBuffer>> {
  const inputs = new MemoryFs()
  inputs.writeFile('executable', data)
  const copies = [plan.binary, 'executable', '755']
  for (const { source, path } of plan.files ?? []) {
    const file = context?.files.get(source)
    if (!file) {
      throw new Error(`Missing runtime file ${source}.`)
    }
    const key = `input-${String(copies.length)}`
    inputs.writeFile(key, file)
    copies.push(path, key, context?.executables.has(source) === true ? '755' : '644')
  }
  const vm = await createKernel({
    kernel: new URL('unkernel.wasm', location.href).href,
    memoryMiB: 1024,
    mounts: { '/inputs': { fs: inputs, readOnly: true } },
  })
  try {
    await command(vm, 'mkdir', ['-p', '/tmp/root', '/tmp/tools'])
    if (plan.base.startsWith('gcr.io/distroless/')) {
      await distrolessBase(plan, inputs, vm, log)
    } else if (plan.base !== 'scratch') {
      await unpack(inputs, vm, plan.base, 'root', log)
    }
    await command(vm, 'sh', ['-ec', copy, 'files', 'copy', ...copies])
    if (plan.upgrade || plan.packages.length > 0) {
      await install(vm, inputs, plan, log)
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
    const packed = await vm.exec('tar', ['-cf', '-', '-C', '/tmp/root', '.'], {
      encoding: 'buffer',
      maxBuffer: limit,
    })
    if (packed.exitCode !== 0 || packed.stdout.length === 0 || packed.stderr.length > 0) {
      throw new Error('Could not export the runtime filesystem.')
    }
    return packed.stdout.slice()
  } finally {
    await vm.stop()
  }
}
