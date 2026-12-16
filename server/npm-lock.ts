import { fields, optional, parse } from '../shared/json.ts'

/** Search a workspace or package's local installation first, then its hoisted copies. */
function resolve(packages: ReadonlyMap<string, unknown>, from: string, name: string): string {
  const suffix = `node_modules/${name}`
  let directory = from
  while (directory !== '') {
    const candidate = `${directory}/${suffix}`
    if (packages.has(candidate)) {
      return candidate
    }
    directory = directory.slice(0, Math.max(0, directory.lastIndexOf('/')))
  }
  return suffix
}

/** npm marks peer-only installations. Shared peers also need the consumers' declarations. */
function npmPeers(content: string): Set<string> {
  const peers = new Set<string>()
  try {
    const packages = fields(fields(parse(content)).get('packages'))
    const paths = new Set<string>()
    for (const [path, value] of packages) {
      const entry = fields(value)
      if (entry.get('peer') === true) {
        paths.add(path)
      }
      for (const name of optional(entry.get('peerDependencies'), fields)?.keys() ?? []) {
        paths.add(resolve(packages, path, name))
      }
    }
    for (const path of paths) {
      const installed = optional(packages.get(path), fields)
      const version = installed?.get('version')
      const name = installed?.get('name') ?? path.split('node_modules/').at(-1)
      if (typeof name === 'string' && typeof version === 'string') {
        peers.add(`${name}@${version}`)
      }
    }
  } catch {
    // Older lockfiles without a packages map provide no installed peer identities.
    return new Set()
  }
  return peers
}

export { npmPeers }
