import { execFileSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'

import type { Database } from '@tursodatabase/database'
import { afterEach, beforeEach, expect, it } from 'vitest'

import { array, fields, parse, string } from '../shared/json.ts'
import { openDatabase } from './database.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import { newestOnBranch, parseArtifact, SBOMS } from './image-artifacts.ts'
import {
  imageInventory,
  refreshImageInventories,
  refreshImageInventory,
  storedComponents,
  storedSbom,
} from './image-inventory.ts'

/*
 * The recordings are Visorian/bomscan's Image artifacts workflow runs on `feat/plan-1-bomscan`,
 * read through the app's refresh by scripts/record-image-artifacts.ts; `main` has no artifacts.
 */
const token = 'replayed-personal-access-token'
const repository = 'Visorian/bomscan'
const branch = 'feat/plan-1-bomscan'
let directory = ''
let database: Database

/** A token connection answered from a recording, and every URL it requested. */
async function replayed(name: string): Promise<{ github: GitHub; requests: string[] }> {
  const text = await readFile(new URL(`fixtures/github/${name}`, import.meta.url), 'utf8')
  const replay = replayGitHub(parseRecordings(parse(text)), token)
  const requests: string[] = []
  const github = new GitHub({ auth: 'token', personalAccessToken: token }, async (input, init) => {
    requests.push(input instanceof Request ? input.url : String(input))
    return await replay(input, init)
  })
  return { github, requests }
}

/** The file GitHub's storage served for the recorded artifact download. */
async function downloaded(name: string): Promise<ReadonlyMap<string, unknown>> {
  const text = await readFile(new URL(`fixtures/github/${name}`, import.meta.url), 'utf8')
  const storage = parseRecordings(parse(text)).find(
    (recording) => recording.request.identity === 'storage',
  )
  return fields(storage?.response.body)
}

/** Every component of a CycloneDX component list, nested ones after their parent. */
function cyclonedxComponents(value: unknown): ReadonlyMap<string, unknown>[] {
  return (Array.isArray(value) ? value : []).flatMap((entry) =>
    [fields(entry)].concat(cyclonedxComponents(fields(entry).get('components'))),
  )
}

async function refresh(name: string, on = branch): Promise<string[]> {
  const { github, requests } = await replayed(name)
  try {
    await refreshImageInventories(database, github, [{ branch: on, repository }])
  } finally {
    github.close()
  }
  return requests
}

beforeEach(async () => {
  directory = execFileSync('mktemp', ['-d', '-p', '/tmp', 'bomscan-images-test.XXXXXX'], {
    encoding: 'utf8',
  }).trim()
  database = await openDatabase(join(directory, 'bomscan.db'))
})

afterEach(async () => {
  await database.close()
  await rm(directory, { force: true, recursive: true })
})

it('stores every component of the SBOMs the action uploaded, and downloads an artifact only once', async () => {
  const artifact = await downloaded('image-sboms.json')
  const first = await refresh('image-sboms.json')
  expect(first.filter((url) => url.endsWith('/zip'))).toHaveLength(1)

  const state = await imageInventory(database, repository)
  expect(state).toMatchObject({ error: null, stale: false })
  expect(state.inventory).toMatchObject({
    artifactId: 300_003,
    branch,
    build: {
      runId: 300_017,
      runUrl: 'https://github.com/Visorian/bomscan/actions/runs/300017',
      sha: '34d3d331f38117c85735834ae2677548384ecc95',
    },
    contract: 'bomscan-sboms.json',
    // The build position was recorded later than the artifact: the branch moved on without a scan.
    position: {
      behind: 28,
      branch,
      newer: { sha: 'b5179f7d042365071ecd244fcb1c3f424f1840e9' },
      sha: '34d3d331f38117c85735834ae2677548384ecc95',
    },
  })
  /*
   * docker-cli's plugins repeat Go modules: 733 components, 373 with a purl, 246 distinct purls.
   * Files, the operating system and the two versionless `cli/cmd/docker` main modules have no
   * identity OSV can match and stay as unmatched components. hardened-base is BellSoft's attestation.
   */
  expect(state.inventory?.images).toStrictEqual([
    {
      components: 733,
      computed: null,
      coverage: null,
      digest: 'sha256:cd58b396e427d1ee8cddcc3f3b7e8d8c2ba45755c5dd5b821b6e615e1ccf4586',
      packages: 245,
      reference:
        'docker.io/library/docker@sha256:cd58b396e427d1ee8cddcc3f3b7e8d8c2ba45755c5dd5b821b6e615e1ccf4586',
      service: 'docker-cli',
      source: 'syft',
      unmatched: 361,
    },
    {
      components: 124,
      computed: null,
      coverage: null,
      digest: 'sha256:587dd3ad24ef5997431f639f8644af2d3ab3efb93eac05c81186d949cd7a020d',
      packages: 9,
      reference:
        'docker.io/bellsoft/hardened-base@sha256:587dd3ad24ef5997431f639f8644af2d3ab3efb93eac05c81186d949cd7a020d',
      service: 'hardened-base',
      source: 'attestation',
      unmatched: 115,
    },
  ])
  expect(state.inventory).toMatchObject({ components: 857, packages: 254 })

  const images = array(artifact.get('images')).map((value) => fields(value))
  const stored = await Promise.all(
    images.map(async (image) => {
      const service = string(image.get('service'))
      return {
        components: await storedComponents(database, repository, service),
        sbom: await storedSbom(database, repository, service),
      }
    }),
  )
  // Every embedded component, unmatched and repeated ones included, in the artifact's order.
  expect(
    stored.map((image) =>
      image.components.map((component) => [component.type, component.name, component.purl]),
    ),
  ).toStrictEqual(
    images.map((image) =>
      cyclonedxComponents(fields(image.get('sbom')).get('components')).map((component) => [
        component.get('type'),
        component.get('name'),
        component.get('purl') ?? null,
      ]),
    ),
  )
  expect(stored.map((image) => image.sbom)).toStrictEqual(images.map((image) => image.get('sbom')))
  const cli = await storedComponents(database, repository, 'docker-cli')
  expect(cli.find((component) => component.name === 'github.com/docker/cli')?.origin).toStrictEqual(
    [
      ['syft:package:foundBy', 'go-module-binary-cataloger'],
      [
        'syft:location:0:layerID',
        'sha256:a8230c3571fefa645a1d7bc3cf77b997b7e5f93b8a45d3ea610f8fb855f45d8a',
      ],
      ['syft:location:0:path', '/usr/local/libexec/docker/cli-plugins/docker-buildx'],
    ],
  )

  const second = await refresh('image-sboms.json')
  expect(second.some((url) => url.endsWith('/zip') || url.startsWith('https://storage.'))).toBe(
    false,
  )
  expect(second.some((url) => url.includes('/actions/artifacts?name=bomscan-sboms.json'))).toBe(
    true,
  )
})

it('keeps the stored inventory, marked stale, when the default branch has no artifact', async () => {
  await refresh('image-sboms.json', 'main')
  await expect(imageInventory(database, repository)).resolves.toMatchObject({
    error: 'Visorian/bomscan: no bomscan-sboms.json artifact on main',
    // Without an artifact ever read, what the images ship is unknown, not empty.
    inventory: null,
    stale: false,
  })

  await refresh('image-sboms.json')
  await refresh('image-sboms.json', 'main')
  await expect(imageInventory(database, repository)).resolves.toMatchObject({
    error: 'Visorian/bomscan: no bomscan-sboms.json artifact on main',
    inventory: { artifactId: 300_003, branch, contract: 'bomscan-sboms.json' },
    stale: true,
  })
})

it('reads a branch whose only image artifact comes from a retired scan script as one without any', async () => {
  // Recorded while the branch held only the artifact of the scan script bomscan no longer reads.
  // The replay answers nothing else, so a reader that asked for that artifact would fail here.
  const { github, requests } = await replayed('image-unsupported.json')
  try {
    await expect(refreshImageInventory(database, github, { branch, repository })).resolves.toBe(
      'none',
    )
  } finally {
    github.close()
  }
  expect(requests).toStrictEqual([
    'https://api.github.com/repos/Visorian/bomscan/actions/artifacts?name=bomscan-sboms.json&per_page=100',
  ])
  await expect(imageInventory(database, repository)).resolves.toMatchObject({
    error: `Visorian/bomscan: no bomscan-sboms.json artifact on ${branch}`,
    inventory: null,
    stale: false,
  })
})

it('keeps the stored inventory, marked stale, when the connection cannot read Actions', async () => {
  await refresh('image-sboms.json')
  await refresh('image-denied.json')
  await expect(imageInventory(database, repository)).resolves.toMatchObject({
    error:
      'Visorian/bomscan: give the GitHub App or token read access to Actions to read its image artifacts',
    inventory: { artifactId: 300_003, components: 857 },
    stale: true,
  })
})

it('stops a download larger than its bound', async () => {
  const { github } = await replayed('image-sboms.json')
  try {
    await expect(
      github.download('/repos/Visorian/bomscan/actions/artifacts/300003/zip', 1024),
    ).rejects.toThrow('The download is larger than 1024 bytes.')
  } finally {
    github.close()
  }
})

it("skips a fork pull request's artifacts although its branch has the default branch's name", async () => {
  // python/mypy's mypy_primer_diffs artifacts: pull requests upload them, and on master the only
  // one comes from a fork's branch named master. GitHub documents an artifact's `workflow_run` with
  // `repository_id`, where the run ran, and `head_repository_id`, where its commit came from.
  const text = await readFile(new URL('fixtures/github/image-fork.json', import.meta.url), 'utf8')
  const listed = parseRecordings(parse(text)).flatMap((recording) =>
    array(fields(recording.response.body).get('artifacts')).map((entry) =>
      fields(fields(entry).get('workflow_run')),
    ),
  )
  const onMaster = listed.filter((run) => run.get('head_branch') === 'master')
  expect(onMaster).toHaveLength(1)
  // The next-page links name python/mypy by its ID, 7053637: the run ran there, from a fork.
  expect(onMaster[0]?.get('repository_id')).toBe(7_053_637)
  expect(onMaster[0]?.get('head_repository_id')).not.toBe(7_053_637)
  expect(listed.some((run) => run.get('head_repository_id') === run.get('repository_id'))).toBe(
    true,
  )

  const { github, requests } = await replayed('image-fork.json')
  try {
    await expect(
      newestOnBranch(github, 'python/mypy', 'mypy_primer_diffs', 'master'),
    ).resolves.toStrictEqual({ current: null, expired: false })
  } finally {
    github.close()
  }
  // Every page was read, past the fork's artifact on the second.
  expect(requests).toHaveLength(6)
})

it("follows the artifact list's next pages with the App's installation for the owner", async () => {
  const text = await readFile(
    new URL('fixtures/github/image-app-pages.json', import.meta.url),
    'utf8',
  )
  const privateKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({
    format: 'pem',
    type: 'pkcs8',
  })
  const replay = replayGitHub(parseRecordings(parse(text)), token)
  const requests: string[] = []
  const github = new GitHub({ appId: '100001', auth: 'app', privateKey }, async (input, init) => {
    requests.push(input instanceof Request ? input.url : String(input))
    return await replay(input, init)
  })
  try {
    // Visorian/bomscan's main branch has none of the twelve artifacts, five to a page.
    await expect(newestOnBranch(github, repository, SBOMS, 'main', 5)).resolves.toStrictEqual({
      current: null,
      expired: false,
    })
  } finally {
    github.close()
  }
  expect(requests.filter((url) => url.includes('/actions/artifacts'))).toStrictEqual([
    'https://api.github.com/repos/Visorian/bomscan/actions/artifacts?name=bomscan-sboms.json&per_page=5',
    'https://api.github.com/repositories/300002/actions/artifacts?name=bomscan-sboms.json&per_page=5&page=2',
    'https://api.github.com/repositories/300002/actions/artifacts?name=bomscan-sboms.json&per_page=5&page=3',
  ])
})

it('rejects an SBOM artifact without images, a named service and reference, or a timestamp', async () => {
  const artifact = Object.fromEntries(await downloaded('image-sboms.json'))
  const first = Object.fromEntries(fields(array(artifact['images'])[0]))
  const read = (change: Record<string, unknown>) => () =>
    parseArtifact(repository, 1, { ...artifact, ...change })
  expect(read({})).not.toThrow()
  expect(read({ images: [] })).toThrow(TypeError)
  expect(read({ images: [{ ...first, service: '' }] })).toThrow(TypeError)
  expect(read({ images: [{ ...first, reference: '' }] })).toThrow(TypeError)
  expect(read({ scannedAt: 'yesterday' })).toThrow(TypeError)
})

it("keeps a build's run URL only when it is a run of the repository the artifact came from", async () => {
  const artifact = await downloaded('image-sboms.json')
  const build = fields(artifact.get('build'))
  const runUrl = string(build.get('runUrl'))
  const read = (url: string): string | null =>
    parseArtifact(repository, 1, {
      ...Object.fromEntries(artifact),
      build: { ...Object.fromEntries(build), runUrl: url },
    }).build?.runUrl ?? null
  expect(read(runUrl)).toBe(runUrl)
  expect(read(runUrl.replace('Visorian/bomscan', 'visorian/BOMSCAN'))).toBe(
    runUrl.replace('Visorian/bomscan', 'visorian/BOMSCAN'),
  )
  for (const url of [
    'http://github.com/Visorian/bomscan/actions/runs/300017',
    'https://attacker.example/Visorian/bomscan/actions/runs/300017',
    'https://github.com/attacker/bomscan/actions/runs/300017',
    'https://github.com/Visorian/bomscan/actions/runs/1',
    `${runUrl}/../../../../attacker/repo`,
  ]) {
    expect(read(url)).toBeNull()
  }
  // A position stored before run URLs were checked is checked when it is read.
  await refresh('image-sboms.json')
  const stored: unknown = await database.get(
    'SELECT position FROM image_inventories WHERE repository = ?',
    repository,
  )
  const position = fields(parse(string(fields(stored).get('position'))))
  await database.run(
    'UPDATE image_inventories SET position = ? WHERE repository = ?',
    JSON.stringify({ ...Object.fromEntries(position), runUrl: 'https://attacker.example/run' }),
    repository,
  )
  const { inventory } = await imageInventory(database, repository)
  expect(inventory?.position).toMatchObject({ runUrl: null, sha: position.get('sha') })

  // The build itself still counts: only the link is dropped.
  expect(
    parseArtifact(repository, 1, {
      ...Object.fromEntries(artifact),
      build: { ...Object.fromEntries(build), runUrl: 'x' },
    }).build,
  ).toStrictEqual({ runId: 300_017, runUrl: null, sha: string(build.get('sha')) })
})
