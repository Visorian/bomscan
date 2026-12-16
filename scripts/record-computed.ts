/*
 * The engine builds server/computed-fixture.ts's repository. Tests can read the resulting receipt,
 * SBOM, tool identities and checkout without running the engine.
 *
 *   bun run build:engine && bun scripts/record-computed.ts
 */
import { mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { checkoutCommit } from '../server/build-context.ts'
import {
  engineFromEnvironment,
  missingPrerequisites,
  toolIdentities,
} from '../server/computed-engine.ts'
import { createFixtureRepository, removeScratch } from '../server/computed-fixture.ts'
import { collectInventory } from '../server/engine.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const target = join(root, 'server/fixtures/computed/brace-expansion.json')
const work = await mkdtemp(join(tmpdir(), 'bomscan-record-computed-'))
try {
  const engine = engineFromEnvironment(root, work)
  const missing = await missingPrerequisites(engine)
  if (missing.length > 0) {
    throw new Error(`The engine can't build here: ${missing.join('; ')}`)
  }
  const repository = join(work, 'repository')
  const commit = await createFixtureRepository(repository)
  const context = join(work, 'context')
  const checkout = await checkoutCommit(
    { commit, timeout: engine.timeout, token: null, url: `file://${repository}` },
    context,
  )
  const result = await collectInventory(
    {
      output: join(work, 'output'),
      source: { context, dockerfile: 'Dockerfile', kind: 'build', platform: 'linux/amd64' },
    },
    { ...engine, cache: join(work, 'cache') },
  )
  const recording = {
    checkout,
    dockerfile: { path: 'Dockerfile', service: 'bomscan' },
    document: result.document,
    receipt: result.receipt.raw,
    recordedAt: new Date().toISOString(),
    tools: await toolIdentities(engine),
  }
  await writeFile(target, `${JSON.stringify(recording, null, 2)}\n`)
  process.stdout.write(`${target}\n`)
} finally {
  await removeScratch(work)
}
