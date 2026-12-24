import type { BuildRequest } from '../../shared/findings-model.ts'
import { defaultEntries, WORKSPACE } from './javascript-entries.ts'

const inputs = ['Cargo.lock', 'uv.lock', 'poetry.lock', 'Pipfile.lock', 'requirements.txt'] as const
export type DependencyInput = (typeof inputs)[number]

/** Select before fetching source. Keep the existing default for mixed Go and
 * JavaScript projects and let the entry field disambiguate their lockfiles. */
export function dependencyInput(
  paths: ReadonlySet<string> | ReadonlyMap<string, unknown>,
  request: BuildRequest,
): DependencyInput | undefined {
  const entry = request.entry.startsWith('./') ? request.entry.slice(2) : request.entry
  const explicit = inputs.find((path) => path === entry)
  if (!explicit) {
    if (
      entry ||
      paths.has('go.mod') ||
      paths.has('package.json') ||
      defaultEntries.some((path) => paths.has(path))
    ) {
      return undefined
    }
    for (const path of paths.keys()) {
      if (WORKSPACE.test(path)) {
        return undefined
      }
    }
  }
  if (explicit && !paths.has(explicit)) {
    throw new Error(`Missing ${explicit}. Check the project directory and revision.`)
  }
  const file = explicit ?? inputs.find((path) => paths.has(path))
  if (!file) {
    if (paths.has('Cargo.toml')) {
      throw new Error(
        'Rust scans need Cargo.lock. Select the directory containing the workspace lockfile.',
      )
    }
    if (paths.has('pyproject.toml') || paths.has('Pipfile') || paths.has('setup.py')) {
      throw new Error(
        'Python scans need uv.lock, poetry.lock, Pipfile.lock or pinned requirements.txt.',
      )
    }
    return undefined
  }
  if (
    !explicit &&
    file === 'Cargo.lock' &&
    inputs.some((path) => path !== file && paths.has(path))
  ) {
    throw new Error(
      'Found both Rust and Python dependencies. Set Entry point to the file you want to scan.',
    )
  }
  if (request.scripts === 'run') {
    throw new Error(
      'Python and Rust scans read pinned dependencies. Choose Automatic or Skip project scripts.',
    )
  }
  return file
}

export function needsInput(input: DependencyInput, path: string): boolean {
  if (input === 'Cargo.lock') {
    return path === input || path === 'Cargo.toml' || path.endsWith('/Cargo.toml')
  }
  return path === input || (input === 'uv.lock' && path === 'pyproject.toml')
}
