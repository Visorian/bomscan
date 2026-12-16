/*
 * The lockfiles bomscan reads, from the pinned osv-scanner's support matrix. Each is found by its
 * file name anywhere in a repository's tree; the scanner picks its extractor by the same name.
 */

/**
 * Lockfiles osv-scanner 2.7.1 extracts without network access, by file name. Manifests it also
 * reads (`pom.xml`, `requirements.txt`, `packages.config`, `*.deps.json`, `package_config.json`)
 * don't record the installed versions and are left out.
 */
const supported = new Set([
  'Cargo.lock',
  'Gemfile.lock',
  'Pipfile.lock',
  'buildscript-gradle.lockfile',
  'bun.lock',
  'cabal.project.freeze',
  'composer.lock',
  'conan.lock',
  'gems.locked',
  'go.mod',
  'gradle.lockfile',
  'mix.lock',
  'npm-shrinkwrap.json',
  'package-lock.json',
  'packages.lock.json',
  'pdm.lock',
  'pnpm-lock.yaml',
  'poetry.lock',
  'pubspec.lock',
  'pylock.toml',
  'renv.lock',
  'stack.yaml.lock',
  'uv.lock',
  'yarn.lock',
])

/** Gradle's verification metadata only counts in its `gradle/` directory. */
const gradleVerification = 'gradle/verification-metadata.xml'

/** Lockfiles osv-scanner 2.7.1 has no extractor for; they are reported, not downloaded. */
const unsupported = new Set(['bun.lockb', 'deno.lock'])

type LockfileSupport = 'supported' | 'unsupported'

/** Whether a tree path is a lockfile bomscan reads, one it reports as unsupported, or neither. */
function lockfileSupport(path: string): LockfileSupport | null {
  const name = path.slice(path.lastIndexOf('/') + 1)
  if (
    supported.has(name) ||
    path === gradleVerification ||
    path.endsWith(`/${gradleVerification}`)
  ) {
    return 'supported'
  }
  return unsupported.has(name) ? 'unsupported' : null
}

/** Files read beside a `bun.lock`: workspace manifests, Bun's config and dependency patches. */
function isBunContext(path: string): boolean {
  const name = path.slice(path.lastIndexOf('/') + 1)
  return name === 'package.json' || name === 'bunfig.toml' || path.split('/').includes('patches')
}

export { isBunContext, lockfileSupport }
export type { LockfileSupport }
