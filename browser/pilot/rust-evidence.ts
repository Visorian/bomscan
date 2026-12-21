import { array, fields, parse, string } from '../../shared/json.ts'
import { sha256 } from './inputs.ts'
import { checkPackageCount } from './lock-inventory.ts'
import type { BuildLog, BuildResult } from './messages.ts'

const MAX_BYTES = 32 * 1024 ** 2
const DEP_NAME = new TextEncoder().encode('.dep-v0\0')
const MISSING = 'No embedded Cargo metadata (.dep-v0) found. Choose a cargo-auditable Linux binary.'

async function cargoSection(file: Blob) {
  const header = new DataView(await file.slice(0, 64).arrayBuffer())
  if (header.byteLength < 64 || header.getUint32(0) !== 0x7f454c46) {
    throw new Error('Invalid Linux ELF file. Choose a Rust binary with embedded Cargo metadata.')
  }
  const format = header.getUint8(4)
  const encoding = header.getUint8(5)
  const wide = format === 2
  const little = encoding === 1
  if (
    (format !== 1 && format !== 2) ||
    (encoding !== 1 && encoding !== 2) ||
    header.getUint8(6) !== 1 ||
    header.getUint32(20, little) !== 1
  ) {
    throw new Error('Invalid Linux ELF header.')
  }
  function word(data: DataView, at: number) {
    return wide ? Number(data.getBigUint64(at, little)) : data.getUint32(at, little)
  }
  function slice(start: number, size: number) {
    if (size > MAX_BYTES) {
      throw new Error('ELF metadata exceeds 32 MiB.')
    }
    if (
      !Number.isSafeInteger(start) ||
      start < (wide ? 64 : 52) ||
      !size ||
      start > file.size - size
    ) {
      throw new Error('Invalid ELF section range.')
    }
    return file.slice(start, start + size)
  }

  // e_shoff, e_shentsize, e_shnum and e_shstrndx locate the section headers
  // and the section that holds their NUL-terminated names.
  const table = word(header, wide ? 40 : 32)
  const stride = header.getUint16(wide ? 58 : 46, little)
  let count = header.getUint16(wide ? 60 : 48, little)
  let namesIndex = header.getUint16(wide ? 62 : 50, little)
  if (!table || !namesIndex) {
    throw new Error(MISSING)
  }
  if (stride < (wide ? 64 : 40)) {
    throw new Error('Invalid ELF section header size.')
  }
  // With extended numbering the first section stores the count and name index.
  if (!count) {
    const first = new DataView(await slice(table, stride).arrayBuffer())
    count = word(first, wide ? 32 : 20)
    if (namesIndex === 0xffff) {
      namesIndex = first.getUint32(wide ? 40 : 24, little)
    }
    if (count < 0xff00 || first.getUint32(4, little) !== 0) {
      throw new Error('Invalid extended ELF section count.')
    }
  }
  const sections = new DataView(await slice(table, stride * count).arrayBuffer())
  if (namesIndex >= count || sections.getUint32(namesIndex * stride + 4, little) !== 3) {
    throw new Error('Invalid ELF section name table.')
  }
  function section(base: number) {
    const start = word(sections, base + (wide ? 24 : 16))
    const size = word(sections, base + (wide ? 32 : 20))
    return slice(start, size)
  }
  const names = new Uint8Array(await section(namesIndex * stride).arrayBuffer())
  for (let base = stride; base < sections.byteLength; base += stride) {
    const name = sections.getUint32(base, little)
    if (name >= names.length) {
      throw new Error('Invalid ELF section name offset.')
    }
    if (DEP_NAME.every((byte, i) => names[name + i] === byte)) {
      // SHT_NOBITS reserves memory without storing any file data.
      if (sections.getUint32(base + 4, little) === 8) {
        throw new Error(MISSING)
      }
      return section(base)
    }
  }
  throw new Error(MISSING)
}

interface Crate {
  name: string
  version: string
  registry: boolean
}

export async function rustEvidence(file: Blob): Promise<{
  packages: Crate[]
  digest: string
}> {
  const section = await cargoSection(file)
  const raw = await section.arrayBuffer()
  let entries: readonly unknown[]
  let size = 0
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true })
    let json = ''
    await new Blob([raw])
      .stream()
      .pipeThrough(new DecompressionStream('deflate'))
      .pipeTo(
        new WritableStream<Uint8Array>({
          write(chunk) {
            size += chunk.length
            if (size > MAX_BYTES) {
              throw new Error('Decompressed Cargo metadata exceeds 32 MiB.')
            }
            json += decoder.decode(chunk, { stream: true })
          },
        }),
      )
    const data = fields(parse(json + decoder.decode()))
    entries = array(data.get('packages'))
  } catch (error) {
    if (size > MAX_BYTES) {
      throw error
    }
    throw new Error('Invalid embedded Cargo metadata (.dep-v0).', { cause: error })
  }
  const packages = new Map<string, Crate>()
  // Match parseRustAuditable, including build tools and non-registry crates.
  for (const entry of entries) {
    const pkg = fields(entry ?? {})
    const name = string(pkg.get('name') ?? '')
    const version = string(pkg.get('version') ?? '')
    if (name && version) {
      // CLI composition merges equal package versions across sources.
      const key = JSON.stringify([name, version])
      const registry = pkg.get('source') === 'crates.io'
      const previous = packages.get(key)
      if (previous) {
        previous.registry ||= registry
      } else {
        packages.set(key, { name, version, registry })
        checkPackageCount(packages.size)
      }
    }
  }
  if (packages.size === 0) {
    throw new Error('No packages with names and versions in .dep-v0.')
  }
  return { packages: [...packages.values()], digest: await sha256(new Uint8Array(raw)) }
}

export async function rustBuild(file: File, log: BuildLog): Promise<BuildResult> {
  log('Reading embedded Cargo metadata', 10)
  const { packages, digest } = await rustEvidence(file)
  log(`Read ${String(packages.length)} packages from .dep-v0`, 65)
  const scope =
    'Embedded Cargo packages, including the application and build dependencies. Only crates.io packages are checked against OSV.'
  const components = packages.map(({ name, version, registry }) => ({
    type: 'library',
    name,
    version,
    // Preserve private and Git packages without treating them as public crates.
    purl: registry
      ? `pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(version)}`
      : undefined,
  }))
  const document = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: { type: 'file', name: file.name },
      properties: [
        { name: 'bomscan:dep-v0:sha256', value: digest },
        { name: 'bomscan:coverage', value: scope },
      ],
    },
    components,
  }
  const sbom = new File([JSON.stringify(document)], `${file.name}.cdx.json`, {
    type: 'application/json',
  })
  log('Generated the embedded Cargo inventory', 84)
  return { outputs: [{ artifact: file, sbom, scope, components: components.length }], sha: digest }
}
