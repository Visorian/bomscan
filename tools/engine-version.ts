import { spawnSync } from 'node:child_process'
import { dirname } from 'node:path'

/**
 * The version a local engine build of the source tree at `root` reports. It is `git describe` limited
 * to `engine/`: the nearest `vX.Y.Z` tag in HEAD's history without its `v`, such as `0.4.0`, then
 * `-<n>-g<commit>` when `n` commits since the tag changed `engine/`, `<commit>` being the last of them,
 * then `-dirty` when `engine/` has changes Git doesn't ignore, tracked or untracked. Without Git
 * metadata or a matching tag it is `0.0.0-dev`. Identical engine sources thus give an identical
 * binary, whose SHA-256 keys stored computed inventories and the layer cache.
 */
export function engineVersion(root: string): string {
  return sourceVersion(root, 'engine')
}

/** The same description limited to `path` instead of `engine/`. */
export function sourceVersion(root: string, path: string): string {
  const git = (...args: readonly string[]): string | undefined => {
    const result = spawnSync('git', args, {
      cwd: root,
      encoding: 'utf8',
      // Git stops looking at `root`, so a source tree inside another repository doesn't take its tags.
      env: { ...process.env, GIT_CEILING_DIRECTORIES: dirname(root) },
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return result.status === 0 ? result.stdout.trim() : undefined
  }
  const tag = git('describe', '--tags', '--match', 'v[0-9]*', '--abbrev=0')
  if (tag === undefined) {
    return '0.0.0-dev'
  }
  const since = `${tag}..HEAD`
  const changes = Number(git('rev-list', '--count', since, '--', path))
  // %h abbreviates like git describe does: core.abbrev, or by default as long as the repository needs.
  const last =
    changes > 0 ? `-${changes}-g${git('log', '-1', '--format=%h', since, '--', path)}` : ''
  const dirty = (git('status', '--porcelain', '--', path) ?? '') === '' ? '' : '-dirty'
  // --match guarantees the leading v.
  return `${tag.slice(1)}${last}${dirty}`
}
