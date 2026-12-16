/*
 * The public fixtures of the decision record, computed through bomscan's own path (checkout of the
 * release commit with its tags, the engine adapter, storage through the image inventory) and
 * compared with the engine's own output for the same inputs and tool identities: a separate
 * checkout of the release tag like `bomscan-compare` makes, built by the engine executable
 * directly with its own cache. Package identities, versions and where Syft found each package must
 * be equal; serial numbers, timestamps and filesystem fingerprints are not compared.
 *
 * Each fixture downloads its base images and dependencies twice; Umami needs about 10 GiB of memory
 * and minutes per build. Run with BOMSCAN_E2E_PUBLIC=1 and `-t <name>` for one fixture.
 */
import { spawn } from 'node:child_process'
import { mkdir, mkdtemp, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeEach, expect, it } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import { engineFromEnvironment, missingPrerequisites, toolIdentities } from './computed-engine.ts'
import type { ComputedEngine } from './computed-engine.ts'
import { removeScratch } from './computed-fixture.ts'
import { computeImages } from './computed-sboms.ts'
import { openDatabase } from './database.ts'
import { imageInventory, saveInventory, storedComponents } from './image-inventory.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const FIXTURE_TIMEOUT = 1_800_000
const LOCATION_PATH = /^syft:location:\d+:path$/u

interface Fixture {
  readonly name: string
  readonly repository: string
  readonly tag: string
  readonly revision: string
  readonly dockerfile: string
}

let directory = ''
let database: Database

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'bomscan-computed-public-'))
  database = await openDatabase(join(directory, 'bomscan.db'))
})

afterEach(async () => {
  await database.close()
  await removeScratch(directory)
})

async function fixtures(): Promise<Fixture[]> {
  const text = await readFile(join(root, 'validation/public/fixtures.json'), 'utf8')
  return array(fields(parse(text)).get('fixtures')).map((value) => {
    const entry = fields(value)
    return {
      dockerfile: string(entry.get('dockerfile')),
      name: string(entry.get('name')),
      repository: string(entry.get('repository')),
      revision: string(entry.get('revision')),
      tag: string(entry.get('tag')),
    }
  })
}

async function run(command: string, args: readonly string[], cwd: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const child = spawn(command, args, { cwd, stdio: ['ignore', 'ignore', 'inherit'] })
    child.once('error', reject)
    child.once('close', (code) => {
      if (code === 0) {
        resolve()
      } else {
        reject(new Error(`${command} ${args[0] ?? ''} exited with ${String(code)}`))
      }
    })
  })
}

/** One package as compared: identity, version and where Syft found it. */
function packageKey(entry: {
  readonly type: string
  readonly name: string
  readonly version: string | null
  readonly purl: string | null
  readonly origin: readonly (readonly [string, string])[]
}): string {
  const foundBy = entry.origin.filter(([name]) => name === 'syft:package:foundBy')
  const paths = entry.origin.filter(([name]) => LOCATION_PATH.test(name)).map(([, path]) => path)
  return JSON.stringify([
    entry.type,
    entry.name,
    entry.version,
    entry.purl,
    foundBy.map(([, value]) => value),
    paths.toSorted(),
  ])
}

/** Every component of an engine SBOM, nested ones included, read from its CycloneDX properties. */
function engineComponents(value: unknown): string[] {
  return (Array.isArray(value) ? value : []).flatMap((item) => {
    const component = fields(item)
    const properties = Array.isArray(component.get('properties'))
      ? array(component.get('properties')).map((property) => {
          const entry = fields(property)
          return [string(entry.get('name')), string(entry.get('value'))] as const
        })
      : []
    const optional = (name: string): string | null => {
      const found = component.get(name)
      return typeof found === 'string' && found !== '' ? found : null
    }
    return [
      packageKey({
        name: string(component.get('name')),
        origin: properties,
        purl: optional('purl'),
        type: string(component.get('type')),
        version: optional('version'),
      }),
    ].concat(engineComponents(component.get('components')))
  })
}

/** The engine's own build of the release tag, checked out like `bomscan-compare` does. */
async function directBuild(
  fixture: Fixture,
  engine: ComputedEngine,
): Promise<ReadonlyMap<string, unknown>> {
  const source = join(directory, 'direct-source')
  await mkdir(source)
  await run('git', ['init', '--quiet'], source)
  const tag = `refs/tags/${fixture.tag}`
  await run(
    'git',
    ['fetch', '--quiet', '--depth', '1', fixture.repository, `+${tag}:${tag}`],
    source,
  )
  await run(
    'git',
    ['-c', 'advice.detachedHead=false', 'checkout', '--quiet', '--detach', tag],
    source,
  )
  const output = join(directory, 'direct-output')
  await run(
    engine.executable,
    [
      'build',
      '--syft',
      engine.syft,
      '--cache',
      join(directory, 'direct-cache'),
      '--output',
      output,
      '--platform',
      'linux/amd64',
      '--file',
      fixture.dockerfile,
      source,
    ],
    directory,
  )
  return fields(parse(await readFile(join(output, 'sbom.cdx.json'), 'utf8')))
}

it.skipIf(process.env['BOMSCAN_E2E_PUBLIC'] !== '1').each(await fixtures())(
  "stores the engine's own inventory of $name $tag",
  async (fixture) => {
    const engine = { ...engineFromEnvironment(root, directory), cache: join(directory, 'cache') }
    await expect(missingPrerequisites(engine)).resolves.toStrictEqual([])
    const tools = await toolIdentities(engine)
    const repository = `public/${fixture.name}`
    const service = fixture.name
    const inventory = await computeImages(
      { ...engine, remote: () => fixture.repository },
      {
        commit: fixture.revision,
        dockerfiles: [{ context: '.', path: fixture.dockerfile, service }],
        repository,
        token: null,
      },
      tools,
    )
    await saveInventory(database, { branch: 'main', repository }, inventory)

    const state = await imageInventory(database, repository)
    expect(state.inventory?.images[0]?.computed).toMatchObject({
      approach: 'bomscan-engine native build',
      commit: fixture.revision,
      dockerfile: fixture.dockerfile,
      engine: tools.engine,
      platform: 'linux/amd64',
      ...(tools.syft === undefined ? {} : { syft: tools.syft }),
      target: null,
    })
    expect(state.inventory?.images[0]?.computed?.tags).toContain(fixture.tag)
    const stored = (await storedComponents(database, repository, service)).map((component) =>
      packageKey(component),
    )

    const direct = engineComponents((await directBuild(fixture, engine)).get('components'))
    expect(stored.length).toBeGreaterThan(0)
    expect(stored.toSorted()).toStrictEqual(direct.toSorted())
  },
  FIXTURE_TIMEOUT,
)
