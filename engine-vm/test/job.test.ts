import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterAll, beforeAll, expect, test } from 'vitest'

import { engineJob, UsageError } from '../src/job.ts'

let work = ''

beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), 'bomscan-engine-vm-test-'))
})

afterAll(async () => {
  await rm(work, { force: true, recursive: true })
})

test('build maps the context, Dockerfile, output and pinned Syft to guest paths', async () => {
  const context = join(work, 'source')
  const output = join(work, 'sbom-0')
  const args = [
    'build',
    '--cataloger',
    'syft',
    '--syft',
    '/host/.tools/syft',
    '--cache',
    '/host/cache',
    '--output',
    output,
    '--platform',
    'linux/arm64',
    '--file',
    'docker/Dockerfile',
    '--dep-cache-goproxy-scope',
    'acme/app',
    '--dep-cache-crates-scope',
    'acme/app',
    '--build-arg',
    'VERSION=1',
    '--verify=true',
    context,
  ]
  const job = await engineJob(args, true)
  expect(job.args).toStrictEqual([
    'build',
    '--cataloger',
    'syft',
    '--output',
    '/scratch/out/0',
    '--platform',
    'linux/arm64',
    '--file',
    'docker/Dockerfile',
    '--dep-cache-goproxy-scope',
    'acme/app',
    '--dep-cache-crates-scope',
    'acme/app',
    '--build-arg',
    'VERSION=1',
    '--verify=true',
    '--cache',
    '/scratch/cache',
    '--syft',
    '/opt/bomscan/syft',
    '/mnt/bomscan/context/0',
  ])
  expect(job.contexts).toStrictEqual([{ guest: '/mnt/bomscan/context/0', host: context }])
  expect(job.outputs).toStrictEqual([
    { guest: '/scratch/out/0', host: output, published: '/mnt/bomscan/out/0' },
  ])
})

test('a batch with a root and a nested context mounts the checkout once and keeps the nesting', async () => {
  const source = join(work, 'source')
  const manifestPath = join(work, 'batch-manifest.json')
  await writeFile(
    manifestPath,
    JSON.stringify({
      depCacheCratesScope: 'acme/app',
      depCacheGoproxyScope: 'acme/app',
      privateContexts: [source, join(source, 'services/api')],
      schemaVersion: 'bomscan.batch/v1',
      targets: [
        {
          context: source,
          dockerfile: 'Dockerfile',
          id: 'Dockerfile',
          output: join(work, 'sbom-0'),
          platform: 'linux/arm64',
          timeoutMs: 60_000,
        },
        {
          buildArgs: { MODE: 'prod' },
          context: join(source, 'services/api'),
          dockerfile: join(source, 'services/api/Dockerfile'),
          id: 'services/api/Dockerfile',
          output: join(work, 'sbom-1'),
          platform: 'linux/arm64',
          timeoutMs: 60_000,
        },
      ],
    }),
  )
  const args = [
    'build-batch',
    '--manifest',
    manifestPath,
    '--syft',
    '/host/syft',
    '--cache',
    '/host/cache',
  ]
  const job = await engineJob(args, false)
  expect(job.args).toStrictEqual([
    'build-batch',
    '--manifest',
    '/mnt/bomscan/run/manifest.json',
    '--cache',
    '/scratch/cache',
    '--syft',
    '',
  ])
  expect(job.contexts).toStrictEqual([{ guest: '/mnt/bomscan/context/0', host: source }])
  expect(JSON.parse(job.manifest ?? '')).toStrictEqual({
    depCacheCratesScope: 'acme/app',
    depCacheGoproxyScope: 'acme/app',
    privateContexts: ['/mnt/bomscan/context/0', '/mnt/bomscan/context/0/services/api'],
    schemaVersion: 'bomscan.batch/v1',
    targets: [
      {
        context: '/mnt/bomscan/context/0',
        dockerfile: 'Dockerfile',
        id: 'Dockerfile',
        output: '/scratch/out/0',
        platform: 'linux/arm64',
        timeoutMs: 60_000,
      },
      {
        buildArgs: { MODE: 'prod' },
        context: '/mnt/bomscan/context/0/services/api',
        dockerfile: '/mnt/bomscan/context/0/services/api/Dockerfile',
        id: 'services/api/Dockerfile',
        output: '/scratch/out/1',
        platform: 'linux/arm64',
        timeoutMs: 60_000,
      },
    ],
  })
  expect(job.outputs.map((out) => [out.id, out.host, out.guest])).toStrictEqual([
    ['Dockerfile', join(work, 'sbom-0'), '/scratch/out/0'],
    ['services/api/Dockerfile', join(work, 'sbom-1'), '/scratch/out/1'],
  ])
})

test('explicitly disabling Syft keeps a previous guest binary out of builds', async () => {
  const job = await engineJob(['build', '--syft=', '--output', join(work, 'out'), work], true)
  expect(job.args[job.args.indexOf('--syft') + 1]).toBe('')
})

test('flags and commands the guest engine could not honor are refused before anything boots', async () => {
  await expect(engineJob(['fetch', '--image', 'alpine'])).rejects.toThrow(UsageError)
  await expect(engineJob(['build', '--output', join(work, 'x')])).rejects.toThrow(UsageError)
  await expect(
    engineJob(['build', '--output', join(work, 'x'), '--unknown', 'v', work]),
  ).rejects.toThrow(UsageError)
  await expect(
    engineJob(['build', '--output', join(work, 'x'), '--file', '/elsewhere/Dockerfile', work]),
  ).rejects.toThrow(UsageError)
})
