import { fields, optional } from '../../shared/json.ts'

const DOCUMENT_SEPARATOR = /^---[ \t]*$/mu
const PRELUDE_SECTIONS = new Set(['configDependencies', 'packageManagerDependencies'])

function validatePrelude(document: unknown): void {
  const data = fields(document)
  if (data.get('lockfileVersion') !== '9.0' || data.has('patchedDependencies')) {
    throw new Error('Expected a pnpm v9 prelude document before the project lockfile.')
  }
  const importers = optional(data.get('importers'), fields)
  if (!importers) {
    return
  }
  if (importers.size > 1 || (importers.size === 1 && !importers.has('.'))) {
    throw new Error('Unexpected importers in the pnpm prelude lockfile document.')
  }
  const root = optional(importers.get('.'), fields)
  if (!root) {
    return
  }
  for (const [key, value] of root) {
    if (!PRELUDE_SECTIONS.has(key)) {
      throw new Error(`Unsupported pnpm prelude lockfile section: ${key}.`)
    }
    if (key === 'configDependencies' && (optional(value, fields)?.size ?? 0) > 0) {
      throw new Error('pnpm configDependencies are unsupported in offline browser builds.')
    }
  }
}

/**
 * Unwrap a parsed pnpm-lock.yaml value. pnpm v10+ emits a two-document YAML
 * stream when packageManagerDependencies or configDependencies are recorded,
 * placing the prelude first and the project lockfile second.
 */
export function unwrapPnpmLock(parsed: unknown): unknown {
  if (!Array.isArray(parsed)) {
    return parsed
  }
  const documents = parsed.filter((item: unknown) => item !== null && item !== undefined)
  if (documents.length === 1) {
    return documents[0]
  }
  if (documents.length !== 2) {
    throw new Error('Expected one or two YAML documents in pnpm-lock.yaml.')
  }
  validatePrelude(documents[0])
  return documents[1]
}

export function pnpmLockDocument(parsed: unknown): ReadonlyMap<string, unknown> {
  return fields(unwrapPnpmLock(parsed))
}

/** Return the project document slice of a single- or multi-document pnpm-lock.yaml text. */
export function pnpmLockMainText(text: string): string {
  const documents = text.split(DOCUMENT_SEPARATOR).filter((part) => part.trim() !== '')
  return documents.at(-1) ?? ''
}
