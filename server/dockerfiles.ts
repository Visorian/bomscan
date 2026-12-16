/*
 * The Dockerfiles on each repository's default branch, as the lockfile collector's tree listing
 * finds them, and the image service each one computes: the directory's name for `Dockerfile` or
 * `Containerfile` (the repository's name at the root), else the name the file adds, as in
 * `api.Dockerfile` or `Dockerfile.api`. A name two files would share falls back to the paths.
 */
import { posix } from 'node:path'

import type { Database } from '@tursodatabase/database'

import { array, fields, string } from '../shared/json.ts'

const PLAIN = /^(?:dockerfile|containerfile)$/iu
const SUFFIXED = /^(?:dockerfile|containerfile)\.(?<name>[^/]+)$/iu
const PREFIXED = /^(?<name>[^/]+)\.(?:dockerfile|containerfile)$/iu
// Docker reads `<Dockerfile>.dockerignore` as that Dockerfile's ignore file.
const IGNORE_FILE = /\.dockerignore$/iu

interface Dockerfile {
  readonly path: string
  /** The image service its computed SBOM is stored as. */
  readonly service: string
}

function isDockerfile(path: string): boolean {
  const name = posix.basename(path)
  return !IGNORE_FILE.test(name) && (PLAIN.test(name) || SUFFIXED.test(name) || PREFIXED.test(name))
}

/** The service a Dockerfile's name proposes, before names two files share are resolved. */
function proposedService(repository: string, path: string): string {
  const name = posix.basename(path)
  const named = SUFFIXED.exec(name)?.groups?.['name'] ?? PREFIXED.exec(name)?.groups?.['name']
  if (named !== undefined) {
    return named
  }
  const directory = posix.dirname(path)
  return directory === '.'
    ? (repository.split('/').at(-1) ?? repository)
    : posix.basename(directory)
}

/** Each Dockerfile with its service, in path order; a service name never repeats. */
function dockerfileServices(repository: string, paths: readonly string[]): Dockerfile[] {
  const sorted = [...new Set(paths)].toSorted()
  const proposed = sorted.map((path) => ({ path, service: proposedService(repository, path) }))
  const counts = new Map<string, number>()
  for (const entry of proposed) {
    counts.set(entry.service, (counts.get(entry.service) ?? 0) + 1)
  }
  return proposed.map((entry) =>
    counts.get(entry.service) === 1 ? entry : { path: entry.path, service: entry.path },
  )
}

/**
 * Stores the Dockerfiles of a tree listing. A complete listing replaces the stored ones; a
 * truncated one only adds, since it doesn't prove a file is gone.
 */
async function saveDockerfiles(
  database: Database,
  repository: string,
  paths: readonly string[],
  complete: boolean,
): Promise<void> {
  const found = paths.filter((path) => isDockerfile(path))
  await database.batch(
    [
      ...(complete
        ? [{ args: [repository], sql: 'DELETE FROM repository_dockerfiles WHERE repository = ?' }]
        : []),
      ...found.map((path) => ({
        args: [repository, path],
        sql: 'INSERT OR IGNORE INTO repository_dockerfiles VALUES (?, ?)',
      })),
    ],
    'immediate',
  )
}

/** A repository's stored Dockerfiles, each with its service. */
async function repositoryDockerfiles(
  database: Database,
  repository: string,
): Promise<Dockerfile[]> {
  const rows: unknown = await database.all(
    'SELECT path FROM repository_dockerfiles WHERE repository = ?',
    repository,
  )
  return dockerfileServices(
    repository,
    array(rows).map((row) => string(fields(row).get('path'))),
  )
}

export { dockerfileServices, isDockerfile, repositoryDockerfiles, saveDockerfiles }
export type { Dockerfile }
