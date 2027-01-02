import { createHash } from 'node:crypto'

import { packGzipTar } from '../pilot/tar-manifests.ts'

const encoder = new TextEncoder()

export function textFiles(files: Record<string, string>): Map<string, Uint8Array> {
  return new Map(Object.entries(files).map(([path, text]) => [path, encoder.encode(text)]))
}

interface Mapping {
  readonly [key: string]: string | Mapping
}
export function yaml(mapping: Mapping, indent = ''): string {
  return Object.entries(mapping)
    .map(([key, value]) => {
      const name = `${indent}${key.startsWith('@') ? `'${key}'` : key}:`
      if (typeof value === 'string') {
        return `${name} ${value}\n`
      }
      return Object.keys(value).length === 0
        ? `${name} {}\n`
        : `${name}\n${yaml(value, `${indent}  `)}`
    })
    .join('')
}

/** The registry packages of the fixture and a pnpm lockfile that pins them. */
export interface Registry {
  readonly tarballs: ReadonlyMap<string, Uint8Array<ArrayBuffer>>
  readonly lock: string
}

// Each package names itself in its code, so that none disappears from a bundle.
const packages: Record<string, { code: string; dependencies?: Record<string, string> }> = {
  '@scope/widget@1.0.0': { code: 'import "dup"', dependencies: { dup: '2.0.0' } },
  'dup@1.0.0': { code: '' },
  'dup@2.0.0': { code: '' },
  'host@1.0.0': { code: '' },
  'host@2.0.0': { code: '' },
  'plugin@1.0.0': { code: 'import "host"' },
  'two@1.0.0': { code: 'import "plugin"', dependencies: { plugin: '1.0.0', host: '2.0.0' } },
  'unused@1.0.0': { code: '' },
}
const dependencies = {
  '@scope/widget': '1.0.0',
  dup: '1.0.0',
  host: '1.0.0',
  plugin: '1.0.0(host@1.0.0)',
  two: '1.0.0',
  unused: '1.0.0',
}

/** Two versions of `dup` and `host`, and `plugin` with either `host` as its peer. */
export async function registry(): Promise<Registry> {
  const tarballs = new Map<string, Uint8Array<ArrayBuffer>>()
  const pins = await Promise.all(
    Object.entries(packages).map(async ([id, { code, ...rest }]) => {
      const at = id.lastIndexOf('@')
      const [name, version] = [id.slice(0, at), id.slice(at + 1)]
      const peers = name === 'plugin' ? { peerDependencies: { host: '*' } } : {}
      const manifest = { name, version, main: './index.js', ...rest, ...peers }
      const files = textFiles({
        'package/package.json': JSON.stringify(manifest),
        'package/index.js': `${code}\nconsole.log(${JSON.stringify(id)})\n`,
      })
      const bytes = await packGzipTar([...files].map(([path, data]) => ({ path, bytes: data })))
      const file = `${name.slice(name.indexOf('/') + 1)}-${version}.tgz`
      tarballs.set(`https://registry.npmjs.org/${name}/-/${file}`, bytes)
      const integrity = `sha512-${createHash('sha512').update(bytes).digest('base64')}`
      const deprecated = '|-\n      Old.\n\n      Use this: dup@2'
      return [id, { resolution: `{integrity: ${integrity}}`, deprecated }] as const
    }),
  )
  const lock = yaml({
    lockfileVersion: `'9.0'`,
    importers: {
      '.': {
        dependencies: Object.fromEntries(
          Object.entries(dependencies).map(([name, version]) => [
            name,
            { specifier: version.slice(0, 5), version },
          ]),
        ),
      },
    },
    packages: Object.fromEntries(pins),
    snapshots: {
      '@scope/widget@1.0.0': { dependencies: { dup: '2.0.0' } },
      'dup@1.0.0': {},
      'dup@2.0.0': {},
      'host@1.0.0': {},
      'host@2.0.0': {},
      'plugin@1.0.0(host@1.0.0)': { dependencies: { host: '1.0.0' } },
      'plugin@1.0.0(host@2.0.0)': { dependencies: { host: '2.0.0' } },
      'two@1.0.0': { dependencies: { host: '2.0.0', plugin: '1.0.0(host@2.0.0)' } },
      'unused@1.0.0': {},
    },
  })
  return { tarballs, lock }
}

/** A project that imports every package of the registry except `unused`. */
export function project(
  lock: string,
  manifest: Record<string, unknown>,
  files: Record<string, string> = {},
): Map<string, Uint8Array> {
  const versions = Object.entries(dependencies).map(
    ([name, version]) => [name, version.slice(0, 5)] as const,
  )
  return textFiles({
    'package.json': JSON.stringify({
      name: 'demo',
      type: 'module',
      dependencies: Object.fromEntries(versions),
      ...manifest,
    }),
    'pnpm-lock.yaml': lock,
    'src/index.ts': 'import "@scope/widget"\nimport "dup"\nimport "plugin"\nimport "two"\n',
    ...files,
  })
}

/** The package directories that a bundle or a source map names. */
export function bundledPackages(text: string): string[] {
  const paths = text.matchAll(/\.bun\/([^/"]+)\/node_modules\//gu)
  return [...new Set([...paths].map(([, id = '']) => id))].toSorted()
}
