import { createKernel } from 'unkernel/web'

import { array, fields, parse, string } from '../../shared/json.ts'
import { sha256 } from './inputs.ts'
import type { Inventory } from './run.ts'
import type { RuntimePlan } from './runtime.ts'

const registry = 'projects/distroless/locations/us/repositories/gcr.io'
const reference = /^gcr\.io\/distroless\/(static-(debian(\d+)))(?::(nonroot|latest))?$/u
const digest = /^sha256:[a-f\d]{64}$/u
const commit = /^[a-f\d]{40}$/u
const versions = /\("(debian\d+)", "([a-z]+)", "(\d+)"\)/gu
const packages = /^STATIC_PACKAGES = (\{[\s\S]*?^\})/mu
const trailingComma = /,\s*([\]}])/gu
const staticLayers =
  /tars = \[\s*deb\.package\(arch, distro, pkg\)\s+for pkg in packages\s*\] \+ \[([\s\S]*?)\],/u
const commonLayer = /"\/\/common:(\w+)_" \+ distro \+ "_" \+ arch/gu
const derived =
  /deb_derived_package\(\s*name = "(\w+)_%s_%s"[^\n]*\n(?: +\w+ = [^\n]*\n)*? +package = "([\w.+-]+)",/gu
const deb =
  /^https:\/\/snapshot\.debian\.org\/archive\/debian(?:-security)?\/\d{8}T\d{6}Z\/pool\/(?:updates\/)?main\/[\w.+-]+\/[\w.+-]+\/([\w.+~-]+)_([\w.+~-]+)_(amd64|all)\.deb$/u
const release = /^(\d+)\.\d+$/u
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
  const layers = staticLayers.exec(recipe)?.[1]
  if (literal === undefined || layers === undefined) {
    throw new Error('Unsupported Distroless static recipe.')
  }
  const lists = fields(parse(literal.replaceAll(trailingComma, '$1')))
  const names = new Set(array(lists.get(distro)).map((item) => string(item)))
  const rules = [...common.matchAll(derived)]
  for (const [, target] of layers.matchAll(commonLayer)) {
    const matches = rules.filter((rule) => rule[1] === target)
    if (matches.length !== 1) {
      throw new Error('Missing or ambiguous Distroless derived package.')
    }
    names.add(string(matches[0]?.[2]))
  }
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

// A .deb is an ar archive. Only send the data member to the offline guest.
export function debData(bytes: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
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
      if (header.slice(0, 16).trim() === 'data.tar.xz') {
        return bytes.slice(offset, offset + size)
      }
      offset += size + (size % 2)
    }
  }
  throw new Error('Missing Debian data archive.')
}

async function debianVersion(version: string, hash: string, major: string) {
  const url = `https://mirrors.sdu.edu.cn/debian/pool/main/b/base-files/base-files_${version}_amd64.deb`
  const bytes = new Uint8Array(await (await read(url)).arrayBuffer())
  if ((await sha256(bytes)) !== hash) {
    throw new Error('Debian base-files checksum mismatch.')
  }
  const vm = await createKernel({
    kernel: new URL('unkernel.wasm', location.href).href,
    memoryMiB: 256,
  })
  try {
    const result = await vm.exec('tar', ['-xJO', './etc/debian_version'], { input: debData(bytes) })
    const value = result.stdout.trim()
    if (result.exitCode !== 0 || release.exec(value)?.[1] !== major) {
      throw new Error('Unexpected Debian release in base-files.')
    }
    return value
  } finally {
    await vm.stop()
  }
}

export async function distrolessInventory(
  plan: RuntimePlan,
  name: string,
  executable: Uint8Array<ArrayBuffer>,
  scan: File,
  log: (message: string) => void,
): Promise<Inventory> {
  const [, image, distro, major, tag = 'latest'] = reference.exec(plan.base) ?? []
  if (
    image === undefined ||
    distro === undefined ||
    major === undefined ||
    plan.upgrade ||
    plan.packages.length > 0 ||
    plan.links.length > 0
  ) {
    throw new Error('Expected a static Distroless base with a single executable.')
  }
  log(`Resolving declared packages for ${plan.base} on Linux amd64`)
  const [index, platform] = await Promise.all([resolve(image, tag), resolve(image, `${tag}-amd64`)])
  const revision = sourceRevision(tag, index.tags, platform.tags)
  const root = `https://raw.githubusercontent.com/GoogleContainerTools/distroless/${revision}`
  log(`Reading Distroless declarations at ${revision}`)
  async function text(path: string) {
    return await (await read(`${root}/${path}`)).text()
  }
  const [distros, config, recipe, common] = await Promise.all([
    text('distro.bzl'),
    text('static/config.bzl'),
    text('static/static.bzl'),
    text('common/BUILD.bazel'),
  ])
  const codename = [...distros.matchAll(versions)].find(
    (m) => m[1] === distro && m[3] === major,
  )?.[2]
  if (codename === undefined) {
    throw new Error('Unknown Debian distribution.')
  }
  const lock = `private/repos/deb/${codename}.lock.json`
  const declared = staticPackages(distro, config, recipe, common, parse(await text(lock)))
  const base = declared.find((pkg) => pkg.name === 'base-files')
  if (!base) {
    throw new Error('Missing Debian base-files declaration.')
  }
  const os = await debianVersion(base.version, base.sha256, major)
  log(`Verified Debian ${os} from base-files · ${String(declared.length)} declared packages`)
  const manifest = {
    base: plan.base,
    index: index.id,
    amd64: platform.id,
    revision,
    lock: `${root}/${lock}`,
    debian: os,
    packages: declared,
    executable: {
      path: plan.binary,
      sha256: await sha256(executable),
    },
  }
  const doc = fields(parse(await scan.text()))
  const properties = [{ name: 'bomscan:distroless:declarations', value: manifest.lock }]
  const components = [
    ...array(doc.get('components')),
    {
      'bom-ref': `os:debian@${os}`,
      type: 'operating-system',
      name: 'debian',
      version: os,
      properties,
    },
    ...declared.map((pkg) => {
      const purl = `pkg:deb/debian/${pkg.name}@${encodeURIComponent(pkg.version)}?arch=${pkg.arch}&distro=debian-${os}`
      return {
        'bom-ref': purl,
        type: 'library',
        name: pkg.name,
        version: pkg.version,
        purl,
        properties,
      }
    }),
  ]
  const output = {
    ...Object.fromEntries(doc),
    metadata: {
      component: {
        type: 'application',
        name,
        description:
          'Scanned executable and declared Distroless dependencies. Image layers were not scanned.',
      },
      properties: [
        ...properties,
        { name: 'bomscan:distroless:amd64', value: platform.id },
        { name: 'bomscan:executable:sha256', value: manifest.executable.sha256 },
      ],
    },
    components,
  }
  const json = { type: 'application/json' }
  return {
    artifact: new File([JSON.stringify(manifest)], `${name}.runtime.json`, json),
    sbom: new File([JSON.stringify(output)], `${name}.runtime.cdx.json`, json),
    components: components.length,
    scope: `Executable scan plus Debian ${os} and ${String(declared.length)} packages declared by ${plan.base}. No image layers, configuration or file capabilities were scanned. No root filesystem was built.`,
  }
}
