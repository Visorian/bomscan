import { download, sha256 } from './inputs.ts'
import { resolvePackage } from './javascript-npm.ts'
import type { BuildLog } from './messages.ts'
import { nodeAlpineDockerfile } from './official.ts'
import { assembleAlpine } from './runtime.ts'

const alpine = /^FROM (alpine:\d+\.\d+)$/mu
const nodeVersion = /^ENV NODE_VERSION=(\d+\.\d+\.\d+)$/mu
const yarnVersion = /^ENV YARN_VERSION=(\d+\.\d+\.\d+)$/mu
const continuation = /\\\n[ \t]*/gu
const permanent = /\bapk add --no-cache (?!-)([^&\n]+?) +&&/gu
const packageName = /^[a-z\d][a-z\d.+_-]*$/u
const whitespace = /\s+/u
const checksum = /^[\da-f]{64}$/u
const upstream =
  'https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-$ARCH-musl.tar.xz'

// Only read the official docker-node template's literal runtime inputs.
// Build-only virtual packages are removed by the upstream recipe.
export function nodeAlpineInputs(file: string): {
  base: string
  version: string
  yarn: string | undefined
  packages: string[]
} {
  const base = alpine.exec(file)?.[1]
  const version = nodeVersion.exec(file)?.[1]
  const yarn = yarnVersion.exec(file)?.[1]
  const packages = [...file.replaceAll(continuation, ' ').matchAll(permanent)].flatMap((match) =>
    (match[1] ?? '').trim().split(whitespace),
  )
  if (
    base === undefined ||
    version === undefined ||
    !file.includes(upstream) ||
    (file.includes('YARN_VERSION') && yarn === undefined) ||
    packages.length === 0 ||
    !packages.every((name) => packageName.test(name))
  ) {
    throw new Error('Unsupported official Node Alpine recipe.')
  }
  return { base, version, yarn, packages }
}

const anonymous = { credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer' } as const

// The official distribution server omits CORS. Take the expected digest
// from Node's own release announcement, independently of the archive mirror.
async function nodeRelease(version: string, log: BuildLog) {
  const prefix = `node-v${version}-linux-x64-musl`
  const file = `${prefix}.tar.xz`
  const source = `https://raw.githubusercontent.com/nodejs/nodejs.org/main/apps/site/pages/en/blog/release/v${version}.md`
  const publication = await fetch(source, anonymous)
  const lines = publication.ok ? (await publication.text()).split('\n') : []
  const hash = lines.find((line) => line.endsWith(`  ${file}`))?.slice(0, -file.length - 2)
  if (hash === undefined || !checksum.test(hash)) {
    throw new Error(`Missing official Node.js SHA-256 for ${file}.`)
  }
  const url = `https://cdn.npmmirror.com/binaries/node/v${version}/${file}`
  log(`Reading ${url}`, 69)
  const response = await fetch(url, { ...anonymous, cache: 'force-cache' })
  const size = Number(response.headers.get('content-length'))
  if (!response.ok || !(size > 0 && size <= 64 * 1024 ** 2)) {
    throw new Error(`Could not read the Node.js archive (HTTP ${String(response.status)}).`)
  }
  const bytes = new Uint8Array(await response.arrayBuffer())
  if (bytes.length !== size || (await sha256(bytes)) !== hash) {
    throw new Error(`Node.js integrity check failed for ${file}.`)
  }
  log(`Verified ${file} · sha256:${hash}`, 70)
  return { prefix, bytes }
}

async function yarnRelease(version: string) {
  const pin = await resolvePackage(new Map(), 'yarn', version)
  if (pin.version !== version) {
    throw new Error('Unexpected Yarn release.')
  }
  return await download(pin)
}

// Keep the real binary and bundled packages the catalogers inspect. Never
// execute the downloaded amd64 binary or package lifecycle scripts.
const install = `
cd /tmp/root
mkdir -p usr/local
tar -xJof /inputs/node -C usr/local --strip-components=1 "$1/bin/node" "$1/lib/node_modules"
if [ "$2" = remove ]; then rm -rf usr/local/lib/node_modules/npm; fi
if [ -n "$3" ]; then
  mkdir -p "opt/yarn-v$3"
  tar -xzof /inputs/yarn -C "opt/yarn-v$3" --strip-components=1
fi
`

export async function runnerAlpine(
  base: string,
  packages: string[],
  log: BuildLog,
  removeNpm = false,
  upgrade = false,
  recipe?: { file: string; ref: string },
): Promise<Uint8Array<ArrayBuffer>> {
  if (packages.length > 64 || !packages.every((name) => packageName.test(name))) {
    throw new Error('Invalid runner APK packages.')
  }
  const { file, ref } = recipe ?? (await nodeAlpineDockerfile(base))
  const plan = nodeAlpineInputs(file)
  log(`Reading ${base} at docker-node ${ref} · ${plan.base}`, 68)
  const [node, yarn] = await Promise.all([
    nodeRelease(plan.version, log),
    plan.yarn === undefined ? undefined : yarnRelease(plan.yarn),
  ])
  return await assembleAlpine(
    plan.base,
    [...plan.packages, ...packages],
    log,
    async (vm, inputs) => {
      inputs.writeFile('node', node.bytes)
      if (yarn) {
        inputs.writeFile('yarn', yarn)
      }
      log('Unpacking the verified Node.js runtime in the offline guest', 79)
      const result = await vm.exec('sh', [
        '-ec',
        install,
        'install',
        node.prefix,
        removeNpm ? 'remove' : 'keep',
        plan.yarn ?? '',
      ])
      if (result.exitCode !== 0 || result.stderr.trim()) {
        throw new Error(result.stderr.slice(-800) || 'Could not unpack the Node.js runtime.')
      }
    },
    { upgrade },
  )
}
