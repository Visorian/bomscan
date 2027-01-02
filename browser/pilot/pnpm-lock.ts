import { readLayout, unquote } from '../../server/pnpm-lock.ts'
import { array, fields, optional, string } from '../../shared/json.ts'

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

const INLINE =
  /(?<key>[^\s:,{}'"]+): (?<value>'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^,{}'"][^,{}]*)(?:, |\}$)/gu

// The lockfile reader leaves inline mappings such as `resolution` as text.
function inlineMapping(text: string) {
  if (!text.startsWith('{') || !text.endsWith('}')) {
    return text
  }
  const entries = [...text.slice(1).matchAll(INLINE)]
  const length = entries.reduce((total, [entry]) => total + entry.length, 1)
  if (text !== '{}' && length !== text.length) {
    return text
  }
  return Object.fromEntries(
    entries.map(({ groups }) => [groups?.['key'] ?? '', unquote(groups?.['value'] ?? '')]),
  )
}

type Mapping = NonNullable<ReturnType<typeof readLayout>>['document']
interface Plain {
  [key: string]: string | Plain
}
function plain(mapping: Mapping): Plain {
  return Object.fromEntries(
    [...mapping].map(([key, value]) => [
      key,
      typeof value === 'string' ? inlineMapping(value) : plain(value),
    ]),
  )
}

/** Parse the text of a pnpm-lock.yaml. Inline lists stay text, which `compatible` reads. */
export function parsePnpmLock(text: string): unknown {
  const documents = text.split(DOCUMENT_SEPARATOR).filter((part) => part.trim() !== '')
  return unwrapPnpmLock(
    documents.map((document) => {
      const layout = readLayout(document)
      if (!layout) {
        throw new Error('Could not read the pnpm lockfile.')
      }
      return plain(layout.document)
    }),
  )
}

/** Return the project document slice of a single- or multi-document pnpm-lock.yaml text. */
export function pnpmLockMainText(text: string): string {
  const documents = text.split(DOCUMENT_SEPARATOR).filter((part) => part.trim() !== '')
  return documents.at(-1) ?? ''
}

const UNSAFE = /[\\\p{Cc}]/u
export function pnpmPath(path: string, archive = false): boolean {
  return (
    !UNSAFE.test(path) &&
    path
      .split('/')
      .every(
        (part) =>
          part !== '' && part !== '.' && part !== '..' && (archive || part !== 'node_modules'),
      )
  )
}

// The lightweight lock reader leaves flow sequences as text.
function platforms(value: unknown): string[] {
  if (typeof value !== 'string') {
    return array(value).map((item) => string(item))
  }
  if (value.startsWith('[') && value.endsWith(']')) {
    return value
      .slice(1, -1)
      .split(',')
      .map((item) => unquote(item.trim()))
  }
  return [value]
}

export function compatible(pkg: ReadonlyMap<string, unknown>, cpu: string, libc: string): boolean {
  for (const [field, target] of [
    ['os', 'linux'],
    ['cpu', cpu],
    ['libc', libc],
  ] as const) {
    const value = pkg.get(field)
    if (value === undefined) {
      continue
    }
    const choices = platforms(value)
    if (
      choices.includes(`!${target}`) ||
      (!choices.includes(target) &&
        !choices.includes('any') &&
        choices.some((item) => !item.startsWith('!')))
    ) {
      return false
    }
  }
  return true
}

/** Resolve a link inside the project. The root package is `.`, as in the lockfile. */
export function workspaceLink(
  owner: string,
  ref: string,
  known: (path: string) => boolean,
): string {
  const path = owner === '.' ? [] : owner.split('/')
  for (const part of ref.slice(5).split('/')) {
    if (part === '..' && path.length > 0) {
      path.pop()
    } else if (part !== '.') {
      if (!pnpmPath(part)) {
        throw new Error(`Invalid pnpm workspace link: ${ref}.`)
      }
      path.push(part)
    }
  }
  const target = path.join('/') || '.'
  if (!known(target)) {
    throw new Error(`Invalid pnpm workspace link: ${ref}.`)
  }
  return target
}
