import { sha256 } from './inputs.ts'
import type { Inventory } from './messages.ts'
import { dockerLibraryReport } from './nginx-report.ts'

interface Package {
  name: string
  version: string
  license: string
}
const heading = /^### /mu
const packageHeader = /^`apk` package: `([a-zA-Z0-9][\w.+-]*)`\n\n```console\n/u
const packageVersion = /^[\w.+-]+-r\d+$/u
const release = /^(\d+\.\d+\.\d+)-r\d+$/u

const minirootfs = /^ADD alpine-minirootfs-(\d+\.\d+\.\d+)-x86_64\.tar\.gz \/(?: # buildkit)?$/mu

// Parse apk info from the publisher's report, without fabricating a filesystem.
export function alpinePackages(
  local: string,
  amd64 = '',
): { version: string; packages: Package[] } {
  const [header = '', ...sections] = local.split(heading)
  if (!header.includes('\n## `apk` (`.apk`-based packages)\n')) {
    throw new Error('Missing Alpine package report.')
  }
  const packages = new Map<string, Package>()
  for (const section of sections) {
    const match = packageHeader.exec(section)
    const name = match?.[1]
    if (!match || name === undefined || packages.has(name)) {
      throw new Error('Invalid or duplicate APK package in Docker Library report.')
    }
    const lines = section.slice(match[0].length).trimEnd().split('\n')
    const [description = ''] = lines
    const version = description.slice(name.length + 1, -' description:'.length)
    const full = `${name}-${version}`
    const index = lines.indexOf(`${full} license:`)
    const license = lines[index + 1]
    if (
      !packageVersion.test(version) ||
      description !== `${full} description:` ||
      index === -1 ||
      index + 1 >= lines.length - 1 ||
      license === undefined ||
      license.trim() === '' ||
      lines.at(-1) !== '```'
    ) {
      throw new Error(`Incomplete Docker Library APK report for ${name}.`)
    }
    packages.set(name, { name, version, license })
  }
  // Older minirootfs releases have /etc/alpine-release but no separate
  // alpine-release package. Their ADD history records the exact release.
  const version = packages.has('alpine-release')
    ? release.exec(packages.get('alpine-release')?.version ?? '')?.[1]
    : minirootfs.exec(amd64)?.[1]
  if (version === undefined || packages.size === 0) {
    throw new Error('Missing Alpine release in Docker Library package report.')
  }
  return { version, packages: [...packages.values()] }
}

export async function alpineInventory(
  base: string,
  name: string,
  log: (msg: string) => void,
): Promise<Inventory> {
  const report = await dockerLibraryReport(base, log)
  const { version, packages } = alpinePackages(report.local, report.amd64)
  const components = packages.map((pkg) => {
    const purl = `pkg:apk/alpine/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}?arch=x86_64&distro=alpine-${version}`
    return {
      'bom-ref': purl,
      type: 'library',
      name: pkg.name,
      version: pkg.version,
      purl,
      licenses: [{ license: { name: pkg.license } }],
    }
  })
  const os = {
    'bom-ref': `os:alpine@${version}`,
    type: 'operating-system',
    name: 'alpine',
    version,
  }
  const source = report.remoteURL.includes('/master/')
    ? 'Docker Library'
    : 'The Docker Library archive'
  const scope = `${source} reports ${String(packages.length)} APK packages and Alpine ${version} in ${base} for linux/amd64. This covers the base only. It excludes application files, later Dockerfile changes and dependency relationships.`
  const references = await Promise.all(
    [
      { url: report.remoteURL, text: report.remote },
      { url: report.localURL, text: report.local },
    ].map(async ({ url, text }) => ({
      type: 'documentation',
      url,
      hashes: [{ alg: 'SHA-256', content: await sha256(new TextEncoder().encode(text)) }],
    })),
  )
  const doc = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: {
        type: 'container',
        name: report.image,
        version: report.tag,
        externalReferences: references,
      },
      properties: [
        { name: 'bomscan:scope', value: scope },
        { name: 'bomscan:index', value: report.index },
        { name: 'bomscan:linux/amd64', value: report.manifest },
        { name: 'bomscan:imageID', value: report.id },
      ],
    },
    components: [...components, os],
  }
  return {
    artifact: new File([report.local], `${name}.base.md`, { type: 'text/markdown' }),
    sbom: new File([JSON.stringify(doc)], `${name}.base.cdx.json`, { type: 'application/json' }),
    components: doc.components.length,
    scope,
  }
}
