import type { KernelHandle, MemoryFs } from 'unkernel/web'

import { array, fields, parse, string } from '../../shared/json.ts'
import { commonFiles } from './distroless-config.ts'
import { sha256 } from './inputs.ts'
import type { BuildLog } from './messages.ts'
import type { RuntimePlan } from './runtime.ts'

const registry = 'projects/distroless/locations/us/repositories/gcr.io'
const reference = /^gcr\.io\/distroless\/(static(?:-debian\d+)?)(?::(nonroot|latest)(?:-amd64)?)?$/u
const digest = /^sha256:[a-f\d]{64}$/u
const commit = /^[a-f\d]{40}$/u
const versions = /\("(debian\d+)", "([a-z]+)", "(\d+)"\)/gu
const packages = /^STATIC_PACKAGES = (\{[\s\S]*?^\})/mu
const trailingComma = /,\s*([\]}])/gu
const staticLayers =
  /tars = \[\s*deb\.package\(arch, distro, pkg\)\s+for pkg in packages\s*\] \+ \[([\s\S]*?)\],/u
// These are the non-package layers that unpack and commonFiles reproduce.
// A changed layer order can also change the bytes left at an overlapping path.
const supportedLayers = [
  '"//common:rootfs",',
  '"//common:passwd",',
  '"//common:home",',
  '"//common:group",',
  '"//common:tmp",',
  '":nsswitch",',
  '"//common:os_release_" + distro,',
  '"//common:cacerts_" + distro + "_" + arch,',
]
const derived =
  /deb_derived_package\(\s*name = "(\w+)_%s_%s"[^\n]*\n(?: +\w+ = [^\n]*\n)*? +package = "([\w.+-]+)",/gu
const deb =
  /^https:\/\/snapshot\.debian\.org\/archive\/debian(?:-security)?\/\d{8}T\d{6}Z\/pool\/(?:updates\/)?main\/[\w.+-]+\/[\w.+-]+\/([\w.+~-]+)_([\w.+~-]+)_(amd64|all)\.deb$/u
const release = /^(\d+)\.\d+$/u
const archivedCA = /^\d{8}~deb\d+u\d+$/u
const pool = /^https:\/\/snapshot\.debian\.org\/archive\/(debian(?:-security)?)\/\d{8}T\d{6}Z\//u
const archivePath = /(?:^|\/)\.{1,2}(?:\/|$)/u
const noExclusions = /^BLOCKED_CA_CERTIFICATES = \[\]$/mu
const decoder = new TextDecoder()

interface DebianPackage {
  name: string
  version: string
  arch: string
  sha256: string
  url: string
}

async function read(url: string) {
  const response = await fetch(url, { credentials: 'omit', redirect: 'error', cache: 'no-cache' })
  if (!response.ok) {
    throw new Error(`Could not read ${url} (HTTP ${String(response.status)}).`)
  }
  return response
}

async function resolve(image: string, tag: string) {
  const root = `https://artifactregistry.googleapis.com/v1/${registry}`
  const pkg = `packages/${image}`
  const info = fields(await (await read(`${root}/${pkg}/tags/${tag}`)).json())
  const version = string(info.get('version'))
  const id = version.slice(version.lastIndexOf('/') + 1)
  if (!digest.test(id) || version !== `${registry}/${pkg}/versions/${id}`) {
    throw new Error('Invalid Distroless image digest.')
  }
  const meta = fields(await (await read(`${root}/dockerImages/${image}@${id}`)).json())
  const tags = array(meta.get('tags')).map((item) => string(item))
  if (!tags.includes(tag)) {
    throw new Error('Distroless tag changed during resolution.')
  }
  return { id, tags }
}

// Several commits can publish the same bytes. Match both variants, since
// tags can move between requests. The default variant omits "latest-".
export function sourceRevision(tag: string, index: string[], platform: string[]): string {
  const prefix = tag === 'latest' ? '' : `${tag}-`
  for (const label of index) {
    const ref = label.slice(prefix.length)
    if (
      label.startsWith(prefix) &&
      commit.test(ref) &&
      platform.includes(`${prefix}amd64-${ref}`)
    ) {
      return ref
    }
  }
  throw new Error('No common Distroless source tag for the index and amd64 image.')
}

// Read the literal static package list and only derived packages referenced by
// this image. Never evaluate Starlark or assume every entry in the lock ships.
export function staticPackages(
  distro: string,
  config: string,
  recipe: string,
  common: string,
  lock: unknown,
): DebianPackage[] {
  const literal = packages.exec(config)?.[1]
  const layers = staticLayers
    .exec(recipe)?.[1]
    ?.split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))
  if (
    literal === undefined ||
    layers?.length !== supportedLayers.length ||
    layers.some((line, i) => line !== supportedLayers[i])
  ) {
    throw new Error('Unsupported Distroless static recipe.')
  }
  if (common.includes('BLOCKED_CA_CERTIFICATES') && !noExclusions.test(common)) {
    throw new Error('Unsupported Distroless certificate exclusions.')
  }
  const lists = fields(parse(literal.replaceAll(trailingComma, '$1')))
  const names = new Set(array(lists.get(distro)).map((item) => string(item)))
  const certs = [...common.matchAll(derived)].filter((rule) => rule[1] === 'cacerts')
  if (certs.length !== 1 || certs[0]?.[2] !== 'ca-certificates') {
    throw new Error('Missing or ambiguous Distroless certificate package.')
  }
  names.add('ca-certificates')
  const entries = array(fields(lock).get('packages')).map((item) => fields(item))
  return [...names].map((name) => {
    const matches = entries.filter((row) => row.get('arch') === 'amd64' && row.get('name') === name)
    const [row] = matches
    if (!row || matches.length !== 1) {
      throw new Error(`Missing or ambiguous Distroless package ${name}.`)
    }
    const version = string(row.get('version'))
    const hash = string(row.get('sha256'))
    const url = string(array(row.get('urls'))[0])
    const [, packageName, packageVersion, arch] = deb.exec(url) ?? []
    if (
      archivePath.test(url) ||
      arch === undefined ||
      packageName !== name ||
      packageVersion !== version ||
      !digest.test(`sha256:${hash}`)
    ) {
      throw new Error(`Invalid Debian lock entry for ${name}.`)
    }
    return { name, version, arch, sha256: hash, url }
  })
}

// A .deb is an ar archive. Select the original metadata and payload without installing the package.
export function debMember(
  bytes: Uint8Array<ArrayBuffer>,
  member: 'data' | 'control',
): Uint8Array<ArrayBuffer> {
  if (decoder.decode(bytes.subarray(0, 8)) === '!<arch>\n') {
    for (let offset = 8; offset + 60 <= bytes.length;) {
      const header = decoder.decode(bytes.subarray(offset, offset + 60))
      const size = Number(header.slice(48, 58).trim())
      offset += 60
      if (
        !header.endsWith('`\n') ||
        !Number.isSafeInteger(size) ||
        size <= 0 ||
        offset + size > bytes.length
      ) {
        break
      }
      if (header.slice(0, 16).trim() === `${member}.tar.xz`) {
        return bytes.slice(offset, offset + size)
      }
      offset += size + (size % 2)
    }
  }
  throw new Error(`Missing Debian ${member} archive.`)
}

async function download(pkg: DebianPackage, inputs: MemoryFs) {
  const url =
    pkg.name === 'ca-certificates' && archivedCA.test(pkg.version)
      ? `./licenses/debian/${pkg.sha256}.deb`
      : pkg.url.replace(pool, 'https://mirrors.sdu.edu.cn/$1/')
  const bytes = new Uint8Array(await (await read(url)).arrayBuffer())
  if ((await sha256(bytes)) !== pkg.sha256) {
    throw new Error(`Debian ${pkg.name} checksum mismatch.`)
  }
  inputs.writeFile(`${pkg.name}.control`, debMember(bytes, 'control'))
  inputs.writeFile(`${pkg.name}.data`, debMember(bytes, 'data'))
}

// The static image uses the package payloads and copies the original dpkg
// control and checksum files. The certificate rule keeps only the combined
// trust store and copyright from the data member. No package scripts run.
const unpack = `
cd /tmp/root
mode=$1
shift
mkdir -p var/lib/dpkg/status.d /tmp/ca
for name do
  dir=.
  if [ "$name" = ca-certificates ]; then dir=/tmp/ca; fi
  tar -xJpf "/inputs/$name.data" -C "$dir"
  tar -xJOf "/inputs/$name.control" ./control > "var/lib/dpkg/status.d/$name"
  tar -xJOf "/inputs/$name.control" ./md5sums > "var/lib/dpkg/status.d/$name.md5sums"
done
mkdir -p etc/ssl/certs usr/share/doc/ca-certificates
cp /tmp/ca/usr/share/doc/ca-certificates/copyright usr/share/doc/ca-certificates/
cat /tmp/ca/usr/share/ca-certificates/*/*.crt > etc/ssl/certs/ca-certificates.crt
chmod 555 etc/ssl/certs/ca-certificates.crt usr/share/doc/ca-certificates/copyright
cp /inputs/passwd /inputs/group /inputs/nsswitch.conf etc/
cp /inputs/os-release usr/lib/os-release
chmod "$mode" usr/lib/os-release
mkdir -p tmp
chmod 1777 tmp
cat etc/debian_version
`

const home = `
cd /tmp/root
while [ "$#" -gt 0 ]; do
  mkdir -p ".$1"
  chown "$3" ".$1"
  chmod "$2" ".$1"
  shift 3
done
`

export function staticTarget(plan: RuntimePlan): {
  image: string
  tag: string
} {
  const [, image, tag = 'latest'] = reference.exec(plan.base) ?? []
  if (image === undefined || plan.upgrade || plan.packages.length > 0 || plan.links.length > 0) {
    throw new Error(
      `Expected a static Distroless base with a single executable. Cannot scan this recipe for ${plan.base}. Set an entry point to scan the executable alone.`,
    )
  }
  return { image, tag }
}

export async function distrolessBase(
  plan: RuntimePlan,
  inputs: MemoryFs,
  vm: KernelHandle,
  log: BuildLog,
): Promise<void> {
  const { image, tag } = staticTarget(plan)
  log(`Resolving Debian packages for ${plan.base} on Linux amd64`, 68)
  const [index, platform] = await Promise.all([resolve(image, tag), resolve(image, `${tag}-amd64`)])
  const revision = sourceRevision(tag, index.tags, platform.tags)
  const root = `https://raw.githubusercontent.com/GoogleContainerTools/distroless/${revision}`
  log(`Reading Distroless ${platform.id} at ${revision}`, 70)
  async function text(path: string) {
    return await (await read(`${root}/${path}`)).text()
  }
  const [distros, config, recipe, common, variables, nsswitch] = await Promise.all([
    text('distro.bzl'),
    text('static/config.bzl'),
    text('static/static.bzl'),
    text('common/BUILD.bazel'),
    text('common/variables.bzl'),
    text('static/nsswitch.conf'),
  ])
  // The unversioned static alias moves between Debian releases. Only accept
  // a unique distribution from the recipe with the same platform digest.
  const rows = [...distros.matchAll(versions)].filter(
    ([, name]) => image === 'static' || image === `static-${String(name)}`,
  )
  const [, distro, codename, major] = rows[0] ?? []
  if (
    rows.length !== 1 ||
    distro === undefined ||
    codename === undefined ||
    major === undefined ||
    distro !== `debian${major}`
  ) {
    throw new Error('Unknown Debian distribution.')
  }
  if (image === 'static') {
    const versioned = await resolve(`static-${distro}`, `${tag}-amd64`)
    if (versioned.id !== platform.id) {
      throw new Error('Distroless alias and Debian platform digests differ.')
    }
  }
  const lock = `private/repos/deb/${codename}.lock.json`
  const declared = staticPackages(distro, config, recipe, common, parse(await text(lock)))
  const files = commonFiles(common, variables, major, codename)
  const encoder = new TextEncoder()
  inputs.writeFile('passwd', encoder.encode(files.passwd))
  inputs.writeFile('group', encoder.encode(files.group))
  inputs.writeFile('os-release', encoder.encode(files.release))
  inputs.writeFile('nsswitch.conf', encoder.encode(nsswitch))
  let verified = 0
  await Promise.all(
    declared.map(async (pkg) => {
      await download(pkg, inputs)
      verified++
      log(
        `Verified ${pkg.name} ${pkg.version} · sha256:${pkg.sha256}`,
        71 + (6 * verified) / declared.length,
      )
    }),
  )
  const result = await vm.exec('sh', [
    '-ec',
    unpack,
    'packages',
    files.releaseMode,
    ...declared.map((pkg) => pkg.name),
  ])
  const os = result.stdout.trim()
  if (result.exitCode !== 0 || result.stderr.trim() || release.exec(os)?.[1] !== major) {
    throw new Error(result.stderr.slice(-600) || 'Unexpected Debian package contents.')
  }
  const created = await vm.exec('sh', ['-ec', home, 'home', ...files.homes])
  if (created.exitCode !== 0) {
    throw new Error('Could not apply Distroless home directory ownership.')
  }
  log(`Prepared Debian ${os} and ${String(declared.length)} verified packages for scanning`, 79)
}
