// Run the packaged Go driver on small modules. check-go-proxy.ts serves its files.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { goList, loadDriver } from '../pilot/go-driver.ts'
import { zipFiles } from '../pilot/zip.ts'

const encoder = new TextEncoder()
const main = 'package main\nfunc main() {}\n'
const mod = 'module example.org/app\n\ngo 1.26\n'
const demoMod = 'module example.org/demo\n'
const requires = `${mod}require example.org/demo v1.0.0\n`
const imports = 'package main\nimport _ "example.org/demo"\nfunc main() {}\n'
const format = '{{if not .Standard}}{{.ImportPath}}{{end}}'

const sha = (data: string | Uint8Array) => createHash('sha256').update(data)
const none = 'No Go main package at the root or under cmd/. Choose the package directory.'
const modules = ['# example.org/demo v1.0.0', '## explicit', 'example.org/demo', ''].join('\n')
const vendored = {
  'go.mod': requires,
  'vendor/modules.txt': modules,
  'vendor/example.org/demo/demo.go': 'package demo\n',
  'vendor/example.org/demo/cmd/other/main.go': main,
  'cmd/a/main.go': imports,
}
const commands: [name: string, tree: Record<string, string>, result: string][] = [
  ['the root', { 'main.go': main, 'cmd/a/main.go': main }, '.'],
  ['one command', { 'cmd/a/main.go': main, 'cmd/b/b.go': 'package b\n' }, './cmd/a'],
  [
    'several commands',
    { 'cmd/a/main.go': main, 'cmd/b/main.go': main },
    'Choose a Go entry from cmd/a, cmd/b.',
  ],
  ['no command', { 'lib.go': 'package app\n' }, none],
  [
    'nested modules',
    {
      'cmd/a/main.go': main,
      'cmd/b/go.mod': 'module example.org/b\n',
      'cmd/b/main.go': main,
      'cmd/b/c/main.go': main,
    },
    './cmd/a',
  ],
  ['a nested module at cmd', { 'cmd/go.mod': demoMod, 'cmd/a/main.go': main }, none],
  ['an ignored directory', { 'go.mod': `${mod}ignore ./cmd/a\n`, 'cmd/a/main.go': main }, none],
  [
    'build constraints',
    {
      'cmd/a/main.go': main,
      'cmd/b/main.go': `//go:build windows\n${main}`,
      'cmd/c/main_darwin.go': main,
      'cmd/d/main.go': 'package main\nimport "C"\nfunc main() {}\n',
    },
    './cmd/a',
  ],
  ['a vendored project', vendored, './cmd/a'],
  [
    'several commands beside an unloadable root',
    {
      'go.mod': 'module log\n\ngo 1.26\n',
      'main.go': main,
      'cmd/a/main.go': main,
      'cmd/b/main.go': main,
    },
    'Choose a Go entry from cmd/a, cmd/b.',
  ],
  [
    'an outdated vendor directory',
    { ...vendored, 'vendor/modules.txt': '', 'cmd/b/main.go': main },
    'go: inconsistent vendoring in /s:',
  ],
  [
    'an invalid go.mod',
    { 'go.mod': 'invalid\n', 'cmd/a/main.go': main, 'cmd/b/main.go': main },
    'go: errors parsing go.mod:',
  ],
]

const missingPackage = /package missing is not in std/u

const quiet = () => {
  // Only the result matters.
}

/** One module ZIP with its go.sum, which the changed copies below do not match. */
async function demoModule() {
  const zip = zipFiles()
  const files = { 'demo.go': 'package demo\n', 'go.mod': demoMod }
  const sums: string[] = []
  for (const [name, text] of Object.entries(files)) {
    const path = `example.org/demo@v1.0.0/${name}`
    // oxlint-disable-next-line no-await-in-loop -- keep the order of the entries.
    await zip.add([path], encoder.encode(text))
    sums.push(`${sha(text).digest('hex')}  ${path}\n`)
  }
  const goMod = sha(`${sha(demoMod).digest('hex')}  go.mod\n`).digest('base64')
  const sum = [
    `example.org/demo v1.0.0 h1:${sha(sums.join('')).digest('base64')}`,
    `example.org/demo v1.0.0/go.mod h1:${goMod}`,
    '',
  ].join('\n')
  return { archive: zip.finish(), sum }
}

export async function checkGoList(): Promise<void> {
  const driver = loadDriver('./')
  const { archive, sum } = await demoModule()
  const site = globalThis.fetch
  let served = archive
  let downloads = 0
  globalThis.fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    if (!url.startsWith('https://proxy.golang.org/example.org/demo/@v/v1.0.0.')) {
      return await site(input, init)
    }
    downloads++
    return new Response(url.endsWith('.zip') ? served : demoMod)
  }

  async function list(tree: Record<string, string>, selecting = quiet) {
    const files = new Map(
      Object.entries({ 'go.mod': mod, 'go.sum': sum, ...tree }).map(([path, text]) => [
        `/s/${path}`,
        encoder.encode(text),
      ]),
    )
    let entry = ''
    let before = 0
    downloads = 0
    const { output } = await goList(files, driver, quiet, {
      requireSingle: false,
      select: async (selected) => {
        selecting()
        entry = selected
        before = downloads
        return await Promise.resolve(['list', '-buildvcs=false', '-deps', '-f', format, entry])
      },
    })
    return { entry, before, output }
  }

  for (const [name, tree, expected] of commands) {
    let result: string
    try {
      // oxlint-disable-next-line no-await-in-loop -- each run replaces the global file system.
      result = (await list(tree)).entry
    } catch (error) {
      result = error instanceof Error ? error.message : String(error)
    }
    assert.ok(`${result}\n`.startsWith(`${expected}\n`), `${name}: ${result}`)
  }

  const unloadable: [name: string, tree: Record<string, string>][] = [
    ['a module named like a standard package', { 'go.mod': 'module log\n\ngo 1.26\n' }],
    [
      'a replaced parent module',
      {
        'go.mod': `${mod}require example.org v1.0.0\nreplace example.org => ./parent\n`,
        'parent/go.mod': 'module example.org\n',
        'parent/app/app.go': 'package app\n',
      },
    ],
  ]
  for (const [name, tree] of unloadable) {
    // oxlint-disable-next-line no-await-in-loop -- each run replaces the global file system.
    const { entry } = await list({ ...tree, 'main.go': main, 'cmd/a/main.go': main })
    assert.equal(entry, './cmd/a', name)
  }
  // Module mode finds the same command, so the first error counts.
  let searches = 0
  await assert.rejects(
    list({ 'cmd/a/main.go': 'package main\nimport _ "missing"\n' }, () => {
      searches++
    }),
    missingPackage,
  )
  assert.equal(searches, 1)

  const project = { 'go.mod': requires, 'cmd/a/main.go': imports }
  const { before, output } = await list(project)
  assert.equal(before, 0, 'Finding commands must not download modules')
  assert.equal(output, 'example.org/demo\nexample.org/app/cmd/a\n')

  const directory = new DataView(archive.buffer).getUint32(archive.length - 6, true)
  const change = (at: number, value: number) => {
    const copy = archive.slice()
    new DataView(copy.buffer).setUint32(at, value, true)
    return copy
  }
  const other = zipFiles()
  await other.add(['example.org/demo@v1.0.0/demo.go'], encoder.encode('package other\n'))
  const wrong: [name: string, bytes: Uint8Array<ArrayBuffer>, message: string][] = [
    ['a changed size', change(directory + 24, 12), 'dirhash: Error: Unexpected size'],
    ['an entry outside', change(directory + 42, archive.length), 'EOF'],
    ['a wrong header', change(0, 0), 'zip: not a valid zip file'],
    ['a changed file', other.finish(), 'checksum mismatch'],
  ]
  for (const [name, bytes, message] of wrong) {
    served = bytes
    // oxlint-disable-next-line no-await-in-loop -- each run replaces the global file system.
    await assert.rejects(list(project), (error: Error) => {
      assert.ok(error.message.includes(message), `${name}: ${error.message}`)
      return true
    })
  }
  globalThis.fetch = site
  process.stdout.write('Verified the search for Go commands and the checks of module archives.\n')
}
