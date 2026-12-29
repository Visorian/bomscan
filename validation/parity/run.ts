import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'

import { parse } from '../../shared/json.ts'
import reference from '../public/browser-parity.json'
import { browser } from './browser.ts'
import type { Project, Result } from './comparison.ts'
import { native, run } from './native.ts'
import projects from './projects.json'

if ('CI' in process.env || 'GITHUB_ACTIONS' in process.env) {
  throw new Error('Public parity is manual and local only.')
}
const languages = ['Go', 'JavaScript/TypeScript', 'Python', 'Rust']
assert.equal(projects.length, 40)
assert.equal(new Set(projects.map((p) => p.repository.toLowerCase())).size, 40)
for (const name of languages) {
  assert.equal(projects.filter((p) => p.language === name).length, 10)
}
for (const project of projects) {
  assert.match(project.commit, /^[a-f0-9]{40}$/u)
  assert.match(project.repository, /^[\w.-]+\/[\w.-]+$/u)
}
const selected = new Set(process.argv.slice(2))
for (const key of selected) {
  if (!projects.some((p) => p.repository === key || p.language === key)) {
    throw new Error(`Unknown case ${key}`)
  }
}
const cases = projects.filter(
  (p) => selected.size === 0 || selected.has(p.repository) || selected.has(p.language),
)

async function checkout(project: Project, dir: string) {
  await mkdir(dir)
  await run(dir, 'git', ['init', '-q'])
  await run(dir, 'git', [
    'fetch',
    '--depth=1',
    '--no-tags',
    `https://github.com/${project.repository}.git`,
    project.commit,
  ])
  await run(dir, 'git', ['checkout', '-q', '--detach', project.commit])
}

function rustReference(project: Project) {
  const pin = reference.cases.find(
    (item) =>
      item.commit === project.commit &&
      item.repository === project.repository &&
      item.binary === project.entry,
  )
  assert.ok(pin?.binarySha256 !== undefined)
  return pin
}

async function binary(project: Project) {
  const pin = rustReference(project)
  const output = join('/nix/store', String(project.store))
  await run(process.cwd(), 'nix', ['build', '--no-link', '--print-out-paths', output])
  const file = join(output, 'bin', project.entry)
  assert.equal(
    createHash('sha256')
      .update(await readFile(file))
      .digest('hex'),
    pin.binarySha256,
  )
  return file
}

function difference(left: string[], right: string[]) {
  const present = new Set(right)
  return left.filter((key) => !present.has(key)).map((key) => parse(key))
}

async function attempt(action: () => Promise<Result>, binaryProject?: Project) {
  try {
    const result = await action()
    if (binaryProject) {
      const expected = rustReference(binaryProject)
      assert.ok(result.embedded)
      assert.equal(result.embedded.length, expected.packages)
      const digest = createHash('sha256')
        .update(`${result.embedded.join('\n')}\n`)
        .digest('hex')
      assert.equal(digest, expected.commonSha256, 'Embedded component list changed')
    }
    assert.ok(result.packages.length, 'No matchable versions')
    assert.deepEqual(result.probes, result.packages, 'An exact-version control failed')
    return result
  } catch (error) {
    return { error: (error instanceof Error ? error.message : String(error)).slice(-1600) }
  }
}

type Outcome = Awaited<ReturnType<typeof attempt>>

function diff(a: Result, b: Result) {
  return {
    packages: difference(a.packages, b.packages),
    findings: difference(a.findings, b.findings),
    unversioned: difference(a.unversioned, b.unversioned),
  }
}

function compare(nativeResult: Outcome, browserResult: Outcome) {
  const summary = (r: Outcome) =>
    'error' in r
      ? r
      : {
          scope: r.scope,
          embedded: r.embedded?.length,
          packages: r.packages.length,
          findings: r.findings.length,
          unversioned: r.unversioned.length,
          unversionedSources: r.unversionedSources.map((source) => parse(source)),
        }
  const sides = { native: summary(nativeResult), browser: summary(browserResult) }
  if ('error' in nativeResult || 'error' in browserResult) {
    return { status: 'error', ...sides }
  }
  const nativeOnly = diff(nativeResult, browserResult)
  const browserOnly = diff(browserResult, nativeResult)
  let status = nativeResult.partial === true || browserResult.partial === true ? 'partial' : 'pass'
  if (nativeOnly.findings.length > 0 || browserOnly.findings.length > 0) {
    status = 'findings differ'
  } else if (nativeOnly.unversioned.length > 0 || browserOnly.unversioned.length > 0) {
    status = 'unversioned results differ'
  } else if (nativeOnly.packages.length > 0 || browserOnly.packages.length > 0) {
    status = 'inventory differs'
  }
  return { status, ...sides, nativeOnly, browserOnly }
}

async function check(project: Project, work: string, client: string) {
  const source = join(work, 'source')
  await mkdir(work)
  await checkout(project, source)
  if (project.store !== undefined) {
    const { store: _store, ...rust } = project
    const artifact = binary(project)
    const [built, lock] = await Promise.all([
      attempt(async () => await native(project, await artifact, work), project),
      attempt(async () => await browser({ ...rust, entry: 'Cargo.lock' }, source, work, client)),
    ])
    const elf = await attempt(
      async () => await browser(project, await artifact, join(work, 'elf'), client),
      project,
    )
    return { primary: compare(built, elf), lockfile: compare(built, lock) }
  }
  const [built, scanned] = await Promise.all([
    attempt(async () => {
      const separate = join(work, 'ci')
      await run(work, 'git', ['clone', '--quiet', '--local', source, separate])
      return await native(project, separate, work)
    }),
    attempt(
      async () =>
        await browser(
          project.runner === true ? { ...project, entry: 'pnpm-lock.yaml' } : project,
          source,
          work,
          client,
        ),
    ),
  ])
  const primary = compare(built, scanned)
  if (project.runner === true) {
    const runner = await attempt(
      async () => await browser(project, source, join(work, 'runner'), client),
    )
    return { primary, runner: compare(built, runner) }
  }
  return { primary }
}

const temp = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-parity.XXXXXX'], {
  encoding: 'utf8',
}).trim()
try {
  const client = join(temp, 'client.js')
  const output = resolve('.data/parity')
  await mkdir(output, { recursive: true })
  await run(process.cwd(), 'bun', [
    'build',
    'validation/parity/client.ts',
    '--target',
    'browser',
    '--outfile',
    client,
  ])
  const one = async (project: Project) => {
    const slug = project.repository.replace('/', '_')
    const work = join(temp, slug)
    try {
      const data = await check(project, work, client).catch((error: unknown) => ({
        primary: { status: 'error', error: String(error) },
        lockfile: undefined,
        runner: undefined,
      }))
      const diagnostic = data.lockfile ?? data.runner
      const extra = diagnostic ? [data.lockfile ? 'Cargo.lock' : 'runner', diagnostic.status] : []
      console.log(project.repository, data.primary.status, ...extra)
      await writeFile(
        join(output, `${slug}.json`),
        `${JSON.stringify({ project, ...data }, null, 2)}\n`,
      )
      if (data.primary.status !== 'pass' || diagnostic?.status === 'error') {
        process.exitCode = 1
      }
    } finally {
      await rm(work, { recursive: true, force: true })
    }
  }
  await cases.reduce(async (previous, project) => {
    await previous
    await one(project)
  }, Promise.resolve())
} finally {
  await rm(temp, { recursive: true, force: true })
}
