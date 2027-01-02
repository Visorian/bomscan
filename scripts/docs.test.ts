import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

const root = fileURLToPath(new URL('..', import.meta.url))

const FORBIDDEN_TOKENS = [
  'symmetrical-barnacle',
  'bomscan-internal',
  'visoriandev',
  'l16-linux-',
  'l16-macbook',
  'if the repository is private',
  'while the action repository is private',
  'when visorian/bomscan is private or internal',
  'if visorian/bomscan is private or internal',
  'private pages test site',
  'private github pages site',
  'for private releases',
  "implementation plan lives in this repository's github issues",
] as const

const HEADING_RE = /^#{1,6}\s+(.+?)\s*$/u
const LINK_RE = /(?<!!)\[[^\]]+\]\(([^)\s]+)\)/gu
const HTML_REPO_LINK_RE =
  /href="https:\/\/github\.com\/Visorian\/bomscan(?:\/blob\/main\/([^"#]+))?(?:#([^"]+))?"/gu
const RAW_LINK_RE =
  /\]\(https:\/\/raw\.githubusercontent\.com\/Visorian\/bomscan\/main\/([^)\s]+)\)/gu
const STRIP_PUNCT_RE = /[^\p{L}\p{M}\p{N}\p{Pc}\s-]/gu

function collectMarkdown(directory: string): string[] {
  const results: string[] = []
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name)
    if (entry.isDirectory()) {
      results.push(...collectMarkdown(full))
    } else if (entry.name.endsWith('.md')) {
      results.push(full)
    }
  }
  return results.toSorted()
}

function headingSlugs(markdown: string): Set<string> {
  const counts = new Map<string, number>()
  const slugs = new Set<string>()
  let inFence = false

  for (const line of markdown.split('\n')) {
    if (line.trim().startsWith('```')) {
      inFence = !inFence
      continue
    }
    if (inFence) {
      continue
    }
    const match = HEADING_RE.exec(line)
    if (match === null) {
      continue
    }
    const raw = (match[1] ?? '').replaceAll('`', '').trim().toLowerCase()
    const base = raw.replaceAll(STRIP_PUNCT_RE, '').replaceAll(' ', '-')
    const seen = counts.get(base) ?? 0
    counts.set(base, seen + 1)
    slugs.add(seen === 0 ? base : `${base}-${String(seen)}`)
  }
  return slugs
}

function markdownWithoutFences(markdown: string): string {
  const lines: string[] = []
  let inFence = false
  for (const line of markdown.split('\n')) {
    if (line.trim().startsWith('```')) {
      inFence = !inFence
      continue
    }
    if (!inFence) {
      lines.push(line)
    }
  }
  return lines.join('\n')
}

describe('published documentation hygiene', () => {
  const repoDocs = [join(root, 'README.md'), ...collectMarkdown(join(root, 'docs'))]

  const hygieneFiles = [
    ...repoDocs,
    join(root, 'browser/NOTICE.md'),
    join(root, 'browser/loader/landing.html'),
    join(root, 'actions/image-sbom/action.yml'),
    join(root, 'actions/image-sbom/image-sbom.sh'),
    join(root, '.github/workflows/browser-pages.yml'),
  ]

  it('contains no stale private-repository or internal references', () => {
    const violations: string[] = []
    for (const file of hygieneFiles) {
      const lower = readFileSync(file, 'utf8').toLowerCase()
      const rel = relative(root, file)
      for (const token of FORBIDDEN_TOKENS) {
        if (lower.includes(token)) {
          violations.push(`${rel}: contains ${JSON.stringify(token)}`)
        }
      }
    }
    expect(violations).toStrictEqual([])
  })

  it('keeps relative markdown links and heading anchors valid across README and docs', () => {
    const slugCache = new Map<string, Set<string>>()
    const slugsFor = (file: string): Set<string> => {
      let cached = slugCache.get(file)
      if (cached === undefined) {
        cached = headingSlugs(readFileSync(file, 'utf8'))
        slugCache.set(file, cached)
      }
      return cached
    }

    const broken: string[] = []
    for (const file of repoDocs) {
      const rel = relative(root, file)
      const body = markdownWithoutFences(readFileSync(file, 'utf8'))
      for (const match of body.matchAll(LINK_RE)) {
        const target = match[1] ?? ''
        if (
          target.startsWith('http://') ||
          target.startsWith('https://') ||
          target.startsWith('mailto:')
        ) {
          continue
        }
        const [rawPath = '', fragment = ''] = target.split('#')
        const resolved = rawPath === '' ? file : resolve(dirname(file), rawPath)
        if (!existsSync(resolved)) {
          broken.push(`${rel}: missing target ${target}`)
          continue
        }
        if (fragment !== '' && resolved.endsWith('.md') && !slugsFor(resolved).has(fragment)) {
          broken.push(`${rel}: missing heading #${fragment} in ${relative(root, resolved)}`)
        }
      }
    }
    expect(broken).toStrictEqual([])
  })

  it('keeps repository documentation links in browser/loader/landing.html valid', () => {
    const landing = readFileSync(join(root, 'browser/loader/landing.html'), 'utf8')
    const broken: string[] = []
    for (const match of landing.matchAll(HTML_REPO_LINK_RE)) {
      const repoPath = match[1] ?? 'README.md'
      const fragment = match[2] ?? ''
      const resolved = join(root, repoPath)
      if (!existsSync(resolved)) {
        broken.push(`landing.html: missing target ${repoPath}`)
        continue
      }
      if (fragment !== '' && resolved.endsWith('.md')) {
        const slugs = headingSlugs(readFileSync(resolved, 'utf8'))
        if (!slugs.has(fragment)) {
          broken.push(`landing.html: missing heading #${fragment} in ${repoPath}`)
        }
      }
    }
    expect(broken).toStrictEqual([])
  })

  it('keeps the guides that llms.txt lists for coding agents', () => {
    const paths: string[] = []
    for (const match of readFileSync(join(root, 'browser/public/llms.txt'), 'utf8').matchAll(
      RAW_LINK_RE,
    )) {
      paths.push(match[1] ?? '')
    }
    expect(paths).toContain('docs/github-actions.md')
    expect(paths.filter((path) => !existsSync(join(root, path)))).toStrictEqual([])
  })
})
