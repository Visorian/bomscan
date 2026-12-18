import { array, fields, parse, string } from '../../shared/json.ts'
import { checkout } from './repository.ts'

const REFERENCE =
  /^(?:docker\.io\/)?(?:library\/)?([a-z0-9]+(?:[._-][a-z0-9]+)*)(?::([\w][\w.-]{0,127}))?$/u
const COMMIT = /^[\da-f]{40}$/u
const DIGEST = /^sha256:[\da-f]{64}$/u
const SECTION = /\n\s*\n/u
const FIELD = /^([\w-]+):[ \t]+(.+)$/gmu
const COMMENTS = /^#[^\n]*\n?/gmu
const SCRATCH =
  /^FROM[ \t]+scratch\nADD[ \t]+([\w.-]+\.(?:tar\.gz|tgz))[ \t]+\/(?:\nCMD[ \t]+.+)?$/iu
const decoder = new TextDecoder()

async function library(path: string) {
  const response = await fetch(`https://raw.githubusercontent.com/docker-library/${path}`, {
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-cache',
  })
  if (!response.ok) {
    throw new Error(
      `Could not read Docker Official Images metadata (HTTP ${String(response.status)}).`,
    )
  }
  return await response.text()
}

// Docker Library records inherit the first paragraph's defaults. An architecture
// can select its own commit and directory within the same tag.
function recipe(text: string, tag: string, arch: string) {
  const [defaults, ...records] = text
    .replaceAll(COMMENTS, '')
    .trim()
    .split(SECTION)
    .map((section) => {
      const values = new Map<string, string>()
      for (const [, key = '', value = ''] of section.matchAll(FIELD)) {
        if (values.has(key)) {
          throw new Error(`Ambiguous Docker Library field ${key}.`)
        }
        values.set(key, value.trim())
      }
      return values
    })
  const matches = records.filter((record) => {
    const architectures = record.get('Architectures') ?? defaults?.get('Architectures') ?? 'amd64'
    return (
      architectures.split(', ').includes(arch) &&
      [record.get('Tags'), record.get('SharedTags')].some(
        (tags) => tags?.split(', ').includes(tag) === true,
      )
    )
  })
  const [record] = matches
  if (!record || matches.length !== 1) {
    throw new Error(`Expected one Docker Official Images recipe for ${tag} on ${arch}.`)
  }
  return (key: string) =>
    record.get(`${arch}-${key}`) ??
    record.get(key) ??
    defaults?.get(`${arch}-${key}`) ??
    defaults?.get(key)
}

type Files = ReadonlyMap<string, Uint8Array>

function read(files: Files, path: string) {
  const data = files.get(path)
  if (!data) {
    throw new Error(`Missing image file ${path}.`)
  }
  return data.slice()
}

function gzip(bytes: Uint8Array<ArrayBuffer>) {
  if (bytes[0] !== 0x1f || bytes[1] !== 0x8b || bytes[2] !== 8) {
    throw new Error('Expected a gzip-compressed image layer.')
  }
  return bytes
}

async function blob(files: Files, descriptor: unknown) {
  const entry = fields(descriptor)
  const digest = string(entry.get('digest'))
  if (!DIGEST.test(digest)) {
    throw new Error('Expected an OCI SHA-256 digest.')
  }
  const bytes = read(files, `blobs/${digest.replace(':', '/')}`)
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  const actual = Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')
  if (digest !== `sha256:${actual}` || entry.get('size') !== bytes.length) {
    throw new Error(`OCI integrity check failed for ${digest}.`)
  }
  return bytes
}

async function oci(files: Files, index: string, name: string, tag: string, arch: string) {
  const descriptors = array(fields(parse(index)).get('manifests')).filter((item) => {
    const platform = fields(fields(item).get('platform'))
    return platform.get('os') === 'linux' && platform.get('architecture') === arch
  })
  if (descriptors.length !== 1) {
    throw new Error(`Expected a single linux/${arch} image manifest.`)
  }
  const [descriptor] = descriptors
  const digest = string(fields(descriptor).get('digest'))
  const manifest = fields(parse(decoder.decode(await blob(files, descriptor))))
  const published = await library(`repo-info/master/repos/${name}/remote/${tag}.md`)
  if (!published.split('\n').includes(`$ docker pull ${name}@${digest}`)) {
    throw new Error(`Docker Library has not confirmed ${digest} for ${name}:${tag}.`)
  }
  const config = fields(parse(decoder.decode(await blob(files, manifest.get('config')))))
  if (config.get('os') !== 'linux' || config.get('architecture') !== arch) {
    throw new Error(`Image config does not match linux/${arch}.`)
  }
  const layers = await Promise.all(
    array(manifest.get('layers')).map(async (layer) => {
      if (fields(layer).get('mediaType') !== 'application/vnd.oci.image.layer.v1.tar+gzip') {
        throw new Error('Expected a gzip-compressed OCI tar layer.')
      }
      return gzip(await blob(files, layer))
    }),
  )
  return { layers, source: `${name}:${tag} linux/${arch} OCI manifest ${digest}` }
}

/** Read the publisher's immutable Git tree without running Dockerfile commands. */
export async function officialImage(
  image: string,
  arch: 'amd64' | 'arm64v8',
): Promise<{ layers: Uint8Array<ArrayBuffer>[]; source: string }> {
  const [, name, tag = 'latest'] = REFERENCE.exec(image) ?? []
  if (name === undefined || DIGEST.test(image)) {
    throw new Error('Expected a Docker Official Image name and optional tag, without a digest.')
  }
  const value = recipe(await library(`official-images/master/library/${name}`), tag, arch)
  const repository = value('GitRepo') ?? ''
  const ref = value('GitCommit') ?? ''
  if (!repository.startsWith('https://github.com/') || !COMMIT.test(ref)) {
    throw new Error('Expected a Docker Library recipe pinned to a GitHub commit.')
  }
  const directory = value('Directory') ?? ''
  const { files, sha } = await checkout({ repository, ref, directory, entry: '' }, () => {
    // The caller reports the image as a single download.
  })
  if (sha !== ref) {
    throw new Error('GitHub returned a different commit than Docker Library requested.')
  }
  const file = decoder.decode(read(files, value('File') ?? 'Dockerfile'))
  const platform = arch === 'arm64v8' ? 'arm64' : arch
  if (value('Builder') === 'oci-import') {
    return await oci(files, file, name, tag, platform)
  }
  const archive = SCRATCH.exec(file.replaceAll(COMMENTS, '').trim())?.[1]
  if (archive === undefined) {
    throw new Error(`Building ${image} requires unsupported Dockerfile instructions.`)
  }
  return {
    layers: [gzip(read(files, archive))],
    source: `${name}:${tag} linux/${platform} upstream root filesystem at ${ref}`,
  }
}
