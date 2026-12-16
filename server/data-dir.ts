import { resolve } from 'node:path'

/**
 * Resolves bomscan's persistent data directory so the HTTP server and CLI always open the same
 * `bomscan.db`: `BOMSCAN_DATA_DIR` when set and non-empty, otherwise `<root>/.data`.
 */
function dataDirectory(root: string, given = process.env['BOMSCAN_DATA_DIR']): string {
  const trimmed = given?.trim() ?? ''
  return trimmed === '' ? resolve(root, '.data') : resolve(trimmed)
}

export { dataDirectory }
