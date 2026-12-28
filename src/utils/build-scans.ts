import { shallowRef } from 'vue'

import type {
  ArtifactKind,
  BuildRequest,
  FeedImage,
  FeedRepository,
  RepositoryBuild,
} from '../../shared/findings-model.ts'
import { isBuildStorageKey, storageKeyLabel } from '../../shared/import-keys.ts'

const buildModes: Readonly<Record<NonNullable<BuildRequest['scripts']>, string>> = {
  run: 'Full build',
  auto: 'Fast scan',
  skip: 'No scripts',
}

const artifactLabels: Readonly<Record<ArtifactKind, string>> = {
  generated: 'Build output',
  source: 'Source bundle',
  dependencies: 'External dependencies',
  go: 'Go modules',
  runtime: 'Runtime files',
}

const COMMIT = /^[\da-f]{40}$/u
const SHORT_COMMIT = 7

function buildMode({ scripts = 'auto' }: BuildRequest): string {
  return buildModes[scripts]
}

/** The repository and the workspace package chosen in it. */
function buildName({ repository }: BuildRequest, workspace?: string): string {
  return workspace === undefined || workspace === '.' ? repository : `${repository}/${workspace}`
}

/** Names a build by its options. Its storage key holds only a digest of them. */
function buildLabel(request: BuildRequest, workspace?: string): string {
  const { directory, entry, pythonVersion, ref } = request
  const options = [
    buildMode(request),
    COMMIT.test(ref) ? ref.slice(0, SHORT_COMMIT) : ref,
    directory,
    entry,
    pythonVersion === undefined || pythonVersion === '3.14' ? '' : `Python ${pythonVersion}`,
  ]
  return `${buildName(request, workspace)} (${options.filter(Boolean).join(', ')})`
}

/** What the scan can miss because the build script did not run. Null if it ran or is unknown. */
function skippedScript({ request, script, workspace }: RepositoryBuild): string | null {
  if (script !== 'skipped') {
    return null
  }
  const missing = 'The build script did not run. Bundled dependencies may be missing.'
  if (request.entry) {
    return `${missing} Clear the entry point and choose Full build to include them.`
  }
  if (request.scripts !== 'run') {
    return `${missing} Choose Full build to include them.`
  }
  return workspace === undefined
    ? `${missing} Bomscan cannot run this project's script.`
    : `${missing} A package scan reads only its locked dependencies.`
}

/** The scope a build recorded behind its commit. */
function buildScope(image: FeedImage, { sha }: RepositoryBuild): string {
  const prefix = `${sha} · `
  return image.reference.startsWith(prefix) ? image.reference.slice(prefix.length) : image.reference
}

const builds = shallowRef<ReadonlyMap<string, RepositoryBuild>>(new Map())

/** Keeps the options of the loaded builds, so every view can name them by storage key. */
function rememberBuilds(repositories: readonly FeedRepository[]): void {
  builds.value = new Map(
    repositories.flatMap((entry) => (entry.build ? [[entry.repository, entry.build]] : [])),
  )
}

function savedBuild(key: string): RepositoryBuild | undefined {
  return isBuildStorageKey(key) ? builds.value.get(key) : undefined
}

/** Tells apart scans of the same name, whether of GitHub, an import or a browser build. */
function scanLabel(key: string): string {
  const build = savedBuild(key)
  return build ? buildLabel(build.request, build.workspace) : storageKeyLabel(key)
}

export {
  artifactLabels,
  buildLabel,
  buildMode,
  buildModes,
  buildName,
  buildScope,
  rememberBuilds,
  savedBuild,
  scanLabel,
  skippedScript,
}
