/*
 * Whether a version OSV lists as fixed is a release people install from their registry, or a
 * pre-release or a commit that upgrade advice shouldn't recommend. Dependabot and Snyk only
 * recommend releases, and so does bomscan's package view.
 */

/**
 * A Go pseudo-version: a commit, not a release. Its three forms are `vX.0.0-<time>-<commit>`,
 * `vX.Y.Z-<pre>.0.<time>-<commit>` and `vX.Y.(Z+1)-0.<time>-<commit>`.
 */
const GO_PSEUDO =
  /^v?\d+\.\d+\.\d+-(?:(?:[\da-z.-]+\.)?0\.)?\d{14}-(?<commit>[\da-f]{12})(?:\+incompatible)?$/iu

/** A pre-release in each ecosystem's own syntax; ecosystems not listed have none. */
const PRERELEASE: Readonly<Record<string, RegExp>> = {
  Maven: /-SNAPSHOT$|[.-](?:alpha|beta|rc|cr|m|milestone|ea|preview)[.-]?\d*(?:[.-]|$)/iu,
  Packagist: /^dev-|(?:\d|[._-])(?:dev|alpha|beta|rc|a|b)[._-]?\d*$/iu,
  PyPI: /(?:\d|[._-])(?:a|b|c|rc|alpha|beta|pre|preview|dev)[._-]?\d*(?:[._+-]|$)/iu,
  RubyGems: /[a-z]/iu,
}
// SemVer marks a pre-release with a hyphen after the version core; build metadata (`+…`) is not one.
const SEMVER_PRERELEASE = /^v?\d+(?:\.\d+)*-/u
const SEMVER_ECOSYSTEMS: ReadonlySet<string> = new Set([
  'crates.io',
  'Go',
  'Hex',
  'Node.js',
  'npm',
  'NuGet',
  'Pub',
  'SwiftURL',
])
const SHORT_COMMIT = 7
// A pseudo-version longer than this shows its version core and short commit instead.
const LONG_VERSION = 24

/** The commit a Go pseudo-version names, or null for any other version. */
function pseudoCommit(version: string): string | null {
  return GO_PSEUDO.exec(version)?.groups?.['commit'] ?? null
}

/** Whether a version is a release: neither a pre-release nor a commit. */
function isRelease(version: string, ecosystem: string): boolean {
  const colon = ecosystem.indexOf(':')
  const base = colon === -1 ? ecosystem : ecosystem.slice(0, colon)
  if (SEMVER_ECOSYSTEMS.has(base)) {
    return !SEMVER_PRERELEASE.test(version)
  }
  return !(PRERELEASE[base]?.test(version) ?? false)
}

/** Where an unreleased fix lives, such as "commit 2f1f834" or "pre-release 3.0.0-rc.1". */
function unreleasedName(version: string): string {
  const commit = pseudoCommit(version)
  return commit === null ? `pre-release ${version}` : `commit ${commit.slice(0, SHORT_COMMIT)}`
}

/**
 * A version short enough for one line: a long Go pseudo-version keeps its core and a short commit,
 * such as `v0.0.0-…49b1c1e`. Anything else is returned whole.
 */
function shortVersion(version: string): string {
  const commit = pseudoCommit(version)
  if (commit === null || version.length <= LONG_VERSION) {
    return version
  }
  return `${version.slice(0, version.indexOf('-'))}-…${commit.slice(0, SHORT_COMMIT)}`
}

export { isRelease, pseudoCommit, shortVersion, unreleasedName }
