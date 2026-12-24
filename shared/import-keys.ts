/**
 * Storage-key isolation for imported external targets.
 *
 * GitHub repositories are keyed as `owner/repo` and never contain `:`. Imported target names are
 * validated against `^[a-z0-9][a-z0-9._/-]*$` (also never containing `:`), so prefixing imported
 * targets with `import:` guarantees their inventory, finding, and match rows cannot collide with
 * a GitHub repository of the same display name. The browser keys its builds with `build:` in the
 * same way, next to the lockfile scan of the same repository.
 */
const IMPORT_KEY_PREFIX = 'import:'
const BUILD_KEY_PREFIX = 'build:'

function importStorageKey(name: string): string {
  return `${IMPORT_KEY_PREFIX}${name}`
}

function isImportStorageKey(repository: string): boolean {
  return repository.startsWith(IMPORT_KEY_PREFIX)
}

function buildStorageKey(name: string): string {
  return `${BUILD_KEY_PREFIX}${name}`
}

function isBuildStorageKey(repository: string): boolean {
  return repository.startsWith(BUILD_KEY_PREFIX)
}

/** The name behind a key, whether of a GitHub repository, an import or a browser build. */
function importTargetName(repository: string): string {
  return repository.slice(repository.indexOf(':') + 1)
}

/** The name with its origin, which tells apart scans of the same name. */
function storageKeyLabel(repository: string): string {
  const name = importTargetName(repository)
  if (isBuildStorageKey(repository)) {
    return `${name} (build)`
  }
  return isImportStorageKey(repository) ? `${name} (imported)` : name
}

export {
  buildStorageKey,
  importStorageKey,
  importTargetName,
  isBuildStorageKey,
  isImportStorageKey,
  storageKeyLabel,
}
