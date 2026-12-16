/**
 * Storage-key isolation for imported external targets.
 *
 * GitHub repositories are keyed as `owner/repo` and never contain `:`. Imported target names are
 * validated against `^[a-z0-9][a-z0-9._/-]*$` (also never containing `:`), so prefixing imported
 * targets with `import:` guarantees their inventory, finding, and match rows cannot collide with
 * a GitHub repository of the same display name.
 */
const IMPORT_KEY_PREFIX = 'import:'

function importStorageKey(name: string): string {
  return `${IMPORT_KEY_PREFIX}${name}`
}

function isImportStorageKey(repository: string): boolean {
  return repository.startsWith(IMPORT_KEY_PREFIX)
}

function importTargetName(repository: string): string {
  return isImportStorageKey(repository) ? repository.slice(IMPORT_KEY_PREFIX.length) : repository
}

export { IMPORT_KEY_PREFIX, importStorageKey, importTargetName, isImportStorageKey }
