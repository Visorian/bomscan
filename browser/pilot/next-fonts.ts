import type { MemoryFs } from 'unkernel/web'

import { packageAt, requirement } from './javascript-npm.ts'

const decoder = new TextDecoder()
const sourceFile = /\.[cm]?[jt]sx?$/u
const fontMap = '/tmp/bomscan-fonts.json'

// Turbopack fetches Google Fonts in native code, outside the JS fetch adapter.
// Its local stylesheet map takes CSS by URL. Populate it in the guest with
// real approved responses and embed the WOFF2 bytes so no native GET is left.
const prepare = String.raw`
import { createRequire } from 'node:module'
import { readFile, writeFile } from 'node:fs/promises'

const project = createRequire('/tmp/project/package.json')
const { parse } = project('next/dist/compiled/babel/parser')
const load = name => project('next/dist/compiled/@next/font/dist/google/' + name)

function literal(node) {
  if (node.type === 'StringLiteral' || node.type === 'BooleanLiteral') return node.value
  if (node.type === 'ArrayExpression') return node.elements.map(literal)
  if (node.type === 'ObjectExpression') {
    return Object.fromEntries(node.properties.map(p => {
      if (p.type !== 'ObjectProperty' || p.computed) throw Error('Expected static font options.')
      return [p.key.name ?? p.key.value, literal(p.value)]
    }))
  }
  throw Error('Expected literal Google Font options.')
}

function urls(source) {
  const { program } = parse(source, { sourceType: 'module', plugins: ['typescript', 'jsx'] })
  const fonts = new Map()
  for (const stmt of program.body) {
    if (stmt.type !== 'ImportDeclaration' || stmt.source.value !== 'next/font/google') continue
    for (const spec of stmt.specifiers) {
      if (spec.type === 'ImportSpecifier') fonts.set(spec.local.name, spec.imported.name)
    }
  }
  const result = []
  for (const stmt of program.body) {
    const decl = stmt.type === 'ExportNamedDeclaration' ? stmt.declaration : stmt
    if (decl?.type !== 'VariableDeclaration') continue
    for (const { init } of decl.declarations) {
      if (init?.type !== 'CallExpression' || !fonts.has(init.callee.name)) continue
      const options = init.arguments.length ? literal(init.arguments[0]) : {}
      const {fontFamily, weights, styles, display, selectedVariableAxes} =
        load('validate-google-font-function-call').validateGoogleFontFunctionCall(fonts.get(init.callee.name), options)
      const axes = load('get-font-axes').getFontAxes(fontFamily, weights, styles, selectedVariableAxes)
      result.push(load('get-google-fonts-url').getGoogleFontsUrl(fontFamily, axes, display))
    }
  }
  return result
}

async function stylesheet(url) {
  const css = await (await fetch(url)).text()
  let output = css
  for (const [src, file] of css.matchAll(/src:\s*url\((https:\/\/fonts\.gstatic\.com\/s\/[\w./-]+\.woff2)\)/g)) {
    const bytes = Buffer.from(await (await fetch(file)).arrayBuffer())
    if (bytes.toString('latin1', 0, 4) !== 'wOF2') throw Error('Expected a WOFF2 font file.')
    output = output.replaceAll(src, 'src:url(data:font/woff2;base64,' + bytes.toString('base64') + ')')
  }
  if (!output.includes('data:font/woff2') || output.includes('https:')) {
    throw Error('Expected a Google Fonts stylesheet with WOFF2 files.')
  }
  return output
}

const responses = Object.create(null)
for (const path of JSON.parse(await readFile('/archives/font-sources.json', 'utf8'))) {
  const source = await readFile('/tmp/project/' + path, 'utf8')
  for (const url of urls(source)) responses[url] ??= await stylesheet(url)
}
await writeFile('${fontMap}', JSON.stringify(responses))
if (Object.keys(responses).length) {
  console.log('Prepared fonts for ' + Object.keys(responses).join(', '))
}
`

// Avoid loading the guest helper or parsing sources for unrelated builds.
export function stageFonts(
  inputs: MemoryFs,
  files: ReadonlyMap<string, Uint8Array>,
): { environment: { NEXT_FONT_GOOGLE_MOCKED_RESPONSES: string }; preload: string } | undefined {
  if (requirement(packageAt(files, 'package.json'), 'next') === null) {
    return undefined
  }
  const sources: string[] = []
  for (const [path, content] of files) {
    if (sourceFile.test(path) && decoder.decode(content).includes('next/font/google')) {
      sources.push(path)
    }
  }
  if (sources.length === 0) {
    return undefined
  }
  inputs.writeFile('font-sources.json', JSON.stringify(sources))
  inputs.writeFile('next-fonts.mjs', prepare)
  // Turbopack reads the environment at process startup. A later change to
  // Bun's process.env leaves the native downloader trying to reach Google.
  return {
    environment: { NEXT_FONT_GOOGLE_MOCKED_RESPONSES: fontMap },
    preload: `
if (process.argv[2] === 'build' && process.argv[1]?.endsWith('/next') &&
    process.env.NEXT_FONT_GOOGLE_MOCKED_RESPONSES === '${fontMap}') {
  await import('/archives/next-fonts.mjs')
}
`,
  }
}
