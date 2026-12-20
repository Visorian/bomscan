import { createHash } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

import { array, fields, string } from '../../shared/json.ts'

const archive = 'https://snapshot.debian.org'
const update = /^\d{8}~deb\d+u\d+$/u
const id = /^[a-f\d]{40}$/u
const source = /^ca-certificates_[\d~a-z]+\.(?:dsc|tar\.(?:xz|gz))$/u

async function read(path: string) {
  const response = await fetch(`${archive}/${path}`, { redirect: 'error' })
  if (!response.ok) {
    throw new Error(`Debian snapshot ${path} returned HTTP ${String(response.status)}.`)
  }
  return response
}

async function file(hash: string) {
  if (!id.test(hash)) {
    throw new Error('Invalid Debian snapshot file ID.')
  }
  const bytes = new Uint8Array(await (await read(`file/${hash}`)).arrayBuffer())
  if (bytes.length > 1024 ** 2 || createHash('sha1').update(bytes).digest('hex') !== hash) {
    throw new Error(`Unexpected Debian snapshot file ${hash}.`)
  }
  return bytes
}

// Debian mirrors remove superseded certificate updates. Discover the historical
// updates independently of any project or image. Keep the unmodified archives
// so the tab can check the SHA-256 from the selected build's upstream lock.
export async function prepareCertificates(out: string): Promise<string> {
  const directory = join(out, 'licenses/debian')
  await mkdir(directory, { recursive: true })
  const metadata = fields(await (await read('mr/binary/ca-certificates/')).json())
  const versions = array(metadata.get('result'))
    .map((row) => string(fields(row).get('binary_version')))
    .filter((version) => update.test(version))

  async function stage(version: string) {
    const binary = fields(
      await (await read(`mr/binary/ca-certificates/${version}/binfiles`)).json(),
    )
    const all = array(binary.get('result'))
      .map((row) => fields(row))
      .find((row) => row.get('architecture') === 'all')
    const bytes = await file(string(all?.get('hash')))
    const digest = createHash('sha256').update(bytes).digest('hex')
    await writeFile(join(directory, `${digest}.deb`), bytes)
    const files = fields(
      await (await read(`mr/package/ca-certificates/${version}/srcfiles?fileinfo=1`)).json(),
    )
    const links = await Promise.all(
      [...fields(files.get('fileinfo'))].map(async ([hash, entries]) => {
        const name = string(fields(array(entries)[0]).get('name'))
        if (!source.test(name)) {
          throw new Error('Unexpected Debian certificate source archive.')
        }
        await writeFile(join(directory, name), await file(hash))
        return `[${name}](debian/${name})`
      }),
    )
    return `- [ca-certificates ${version}](debian/${digest}.deb) with ${links.join(' and ')}`
  }
  const rows = await Promise.all(versions.map(async (version) => await stage(version)))
  return `## Debian certificate updates

The browser reads certificate files and package metadata from Debian's archived ca-certificates packages. It never installs these trust stores. Each package includes its copyright and license notices under usr/share/doc/ca-certificates. The corresponding sources accompany each archive.

${rows.join('\n')}
`
}
