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
  lockfile: 'Declared dependencies',
}

const COMMIT = /^[\da-f]{40}$/u
const SHORT_COMMIT = 7

interface BuildOutcome {
  readonly request: BuildRequest
  readonly script?: RepositoryBuild['script']
  readonly workspace?: string | undefined
}

/** Names what the scan did, which can be less than the saved build type asks for. The names of
 * different build types never match, since each type is saved separately. */
function buildOutcome({ request, script = 'ran', workspace }: BuildOutcome): string {
  const { scripts = 'auto' } = request
  if (workspace !== undefined) {
    return scripts === 'run' ? 'Package scan' : 'Fast package scan'
  }
  return scripts === 'run' && script !== 'ran' ? 'Source scan' : buildModes[scripts]
}

/** The repository and the workspace package chosen in it. */
function buildName({ repository }: BuildRequest, workspace?: string): string {
  return workspace === undefined || workspace === '.' ? repository : `${repository}/${workspace}`
}

/** Names a build by its options. Its storage key holds only a digest of them. */
function buildLabel(build: BuildOutcome): string {
  const { request, workspace } = build
  const { directory, entry, pythonVersion, ref } = request
  const options = [
    buildOutcome(build),
    COMMIT.test(ref) ? ref.slice(0, SHORT_COMMIT) : ref,
    directory,
    entry,
    pythonVersion === undefined || pythonVersion === '3.14' ? '' : `Python ${pythonVersion}`,
  ]
  return `${buildName(request, workspace)} (${options.filter(Boolean).join(', ')})`
}

/** What the scan can miss because the build script did not run. Null if it ran or is unknown. */
function skippedScript({ request, script, workspace }: RepositoryBuild): string | null {
  if (script !== 'skipped' && script !== 'unsupported') {
    return null
  }
  const missing = 'The build script did not run. Bundled dependencies may be missing.'
  if (workspace !== undefined) {
    return `${missing} A package scan reads only its locked dependencies.`
  }
  if (script === 'unsupported') {
    return `${missing} Bomscan cannot run this project's script in the browser.`
  }
  return request.entry
    ? `${missing} Clear the entry point and choose Full build to include them.`
    : `${missing} Choose Full build to include them.`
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
  return build ? buildLabel(build) : storageKeyLabel(key)
}

export {
  artifactLabels,
  buildLabel,
  buildModes,
  buildName,
  buildOutcome,
  buildScope,
  rememberBuilds,
  savedBuild,
  scanLabel,
  skippedScript,
}
