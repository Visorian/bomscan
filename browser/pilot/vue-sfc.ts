const QUERY_IMPORT =
  /(\b(?:import|from)\s*(?:\(\s*)?['"])((?:\.\.?|@|~)\/[^'"?\r\n]+)\?(?:raw|url|inline)(['"])/gu
const IMPORT_STATEMENT =
  /(?:^|\n)[ \t]*import\s+(?:type\s+)?(?<clause>[\s\S]*?)\s+from\s+['"][^'"]+['"]\s*;?/gu
const IDENTIFIER = /^[a-z_$][\w$]*$/iu
const DEFAULT_EXPORT = /\bexport\s+default\b/u
const NAMED_SPECIFIER =
  /^(?:type\s+)?(?<imported>[a-z_$][\w$]*)(?:\s+as\s+(?<local>[a-z_$][\w$]*))?$/iu
const OPEN_TAG = /^<([a-z][a-z\d-]*)(?=[\s/>])/iu
const CLOSE_TEMPLATE = /^<\/template\s*>/iu
const OPEN_TEMPLATE = /^<template(?=[\s/>])/iu
const TYPE_IMPORT = /^\s*import\s+type\b/u
const TYPE_SPECIFIER = /^type\s+/u
const NAMESPACE_SPECIFIER = /^\*\s+as\s+([a-z_$][\w$]*)$/iu
const SRC_ATTR = /(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/iu
const SETUP_FLAG = /(?:^|\s)setup(?:\s*=|\s|$)/iu

interface ScriptBlock {
  setup: boolean
  src: string | undefined
  content: string
  leadingLines: number
}

function skipTagEnd(source: string, index: number): number {
  let quote = ''
  for (let i = index; i < source.length; i++) {
    const ch = source[i]
    if (quote) {
      if (ch === quote) {
        quote = ''
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
    } else if (ch === '>') {
      return i + 1
    }
  }
  return source.length
}

function srcAttribute(attrs: string): string | undefined {
  const match = SRC_ATTR.exec(attrs)
  return match?.[1] ?? match?.[2] ?? match?.[3]
}

function lineCount(text: string): number {
  let lines = 0
  for (const ch of text) {
    if (ch === '\n') {
      lines++
    }
  }
  return lines
}

function skipTemplateBlock(source: string, start: number): number {
  let depth = 1
  let cursor = start
  while (cursor < source.length && depth > 0) {
    const next = source.indexOf('<', cursor)
    if (next === -1) {
      return source.length
    }
    if (source.startsWith('<!--', next)) {
      const end = source.indexOf('-->', next + 4)
      cursor = end === -1 ? source.length : end + 3
      continue
    }
    const slice = source.slice(next)
    if (CLOSE_TEMPLATE.test(slice)) {
      depth--
      cursor = skipTagEnd(source, next + 2)
      continue
    }
    if (OPEN_TEMPLATE.test(slice)) {
      const innerEnd = skipTagEnd(source, next + 9)
      const selfClosing = source
        .slice(next, innerEnd - 1)
        .trimEnd()
        .endsWith('/')
      if (!selfClosing) {
        depth++
      }
      cursor = innerEnd
      continue
    }
    cursor = next + 1
  }
  return cursor
}

function parseScriptBlocks(source: string): ScriptBlock[] {
  const blocks: ScriptBlock[] = []
  let i = 0
  while (i < source.length) {
    const open = source.indexOf('<', i)
    if (open === -1) {
      break
    }
    if (source.startsWith('<!--', open)) {
      const end = source.indexOf('-->', open + 4)
      i = end === -1 ? source.length : end + 3
      continue
    }
    const nameMatch = OPEN_TAG.exec(source.slice(open))
    if (!nameMatch) {
      i = open + 1
      continue
    }
    const tag = (nameMatch[1] ?? '').toLowerCase()
    const tagEnd = skipTagEnd(source, open + nameMatch[0].length)
    const attrs = source.slice(open + nameMatch[0].length, Math.max(open, tagEnd - 1))
    if (attrs.trimEnd().endsWith('/')) {
      i = tagEnd
      continue
    }
    if (tag === 'template') {
      i = skipTemplateBlock(source, tagEnd)
      continue
    }
    const closePattern = new RegExp(`<\\/${tag}\\s*>`, 'iu')
    const close = closePattern.exec(source.slice(tagEnd))
    const contentEnd = close ? tagEnd + close.index : source.length
    if (tag === 'script') {
      blocks.push({
        setup: SETUP_FLAG.test(attrs),
        src: srcAttribute(attrs),
        content: source.slice(tagEnd, contentEnd),
        leadingLines: lineCount(source.slice(0, tagEnd)),
      })
    }
    i = close ? contentEnd + close[0].length : source.length
  }
  return blocks
}

// Preserve value imports in <script setup> that are referenced only by the
// stripped <template> so bundling retains their packages in source maps.
function setupValueBindings(code: string): string[] {
  const bindings = new Set<string>()
  for (const match of code.matchAll(IMPORT_STATEMENT)) {
    if (TYPE_IMPORT.test(match[0])) {
      continue
    }
    let clause = (match.groups?.['clause'] ?? '').trim()
    if (!clause) {
      continue
    }
    const braceStart = clause.indexOf('{')
    const braceEnd = clause.lastIndexOf('}')
    if (braceStart !== -1 && braceEnd > braceStart) {
      const inner = clause.slice(braceStart + 1, braceEnd)
      for (const part of inner.split(',')) {
        const trimmed = part.trim()
        if (!trimmed || TYPE_SPECIFIER.test(trimmed)) {
          continue
        }
        const named = NAMED_SPECIFIER.exec(trimmed)?.groups
        const local = named?.['local'] ?? named?.['imported']
        if (local !== undefined && IDENTIFIER.test(local)) {
          bindings.add(local)
        }
      }
      clause = `${clause.slice(0, braceStart)}${clause.slice(braceEnd + 1)}`
        .replaceAll(',', '')
        .trim()
    }
    if (clause.startsWith('*')) {
      const ns = NAMESPACE_SPECIFIER.exec(clause)?.[1]
      if (ns !== undefined) {
        bindings.add(ns)
      }
    } else if (IDENTIFIER.test(clause)) {
      bindings.add(clause)
    }
  }
  return [...bindings]
}

function rewriteAssetQueries(code: string): string {
  return code.replaceAll(QUERY_IMPORT, '$1$2$3')
}

/**
 * Extract the JavaScript/TypeScript module surface of a Vue Single File
 * Component for offline bundling with esbuild. Keeps all script imports and
 * preserves <script setup> value bindings used only in the template.
 */
export function compileVueSfc(source: string): string {
  const blocks = parseScriptBlocks(source)
  if (blocks.length === 0) {
    return 'export default {}\n'
  }
  const parts: string[] = []
  let hasDefaultExport = false
  const retainedBindings: string[] = []
  for (const block of blocks) {
    if (block.src !== undefined && block.src.trim() !== '') {
      const target = JSON.stringify(block.src.trim())
      parts.push(`export * from ${target}\nexport { default } from ${target}\n`)
      hasDefaultExport = true
      continue
    }
    const code = rewriteAssetQueries(block.content)
    if (block.setup) {
      retainedBindings.push(...setupValueBindings(code))
    } else if (DEFAULT_EXPORT.test(code)) {
      hasDefaultExport = true
    }
    const padding = parts.length === 0 ? '\n'.repeat(block.leadingLines) : '\n'
    parts.push(padding + code)
  }
  if (!hasDefaultExport) {
    const refs = [...new Set(retainedBindings)].join(', ')
    parts.push(refs ? `\nexport default [${refs}]\n` : '\nexport default {}\n')
  }
  return parts.join('\n')
}
