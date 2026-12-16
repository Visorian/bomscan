import { expect, it } from 'vitest'

import { parseImportedTargetsResponse } from '../composables/use-imports.ts'
import { imageReference, projectImage, releaseImages } from './project-images.ts'

const digest = `sha256:${'a'.repeat(64)}`
const [reloader, provisioner] = releaseImages

function saved(name: string, references: string[], metadata: unknown, kind = 'oci') {
  return parseImportedTargetsResponse({
    targets: [
      {
        name,
        kind,
        metadata,
        components: 1,
        findings: 0,
        importedAt: 1,
        matchedAt: null,
        matchError: null,
        images: references.map((reference) => ({
          components: 1,
          packages: 1,
          reference,
          service: 'controller',
          source: 'engine',
          digest,
        })),
        packages: 1,
        storageKey: `import:${name}`,
      },
    ],
  })
}

const scan = { platform: 'linux/amd64', verified: false, scanMissing: true }

it('recognizes a release when the registry returns a digest and a canonical host', () => {
  for (const [project, registry] of [
    [reloader, 'ghcr.io/stakater/reloader'],
    [provisioner, 'index.docker.io/rancher/local-path-provisioner'],
  ] as const) {
    const { target } = projectImage(project.image, [])
    const records = saved(target, [`${registry}@${digest}`], {
      ...scan,
      requestedImage: project.image,
    })
    const resolved = projectImage(project.image, records)
    expect(resolved.existing).toBe(records[0])
    expect(resolved.conflict).toBe(false)
  }
})

it('protects manual imports, verified images and other releases sharing the target name', () => {
  const { target } = projectImage(reloader.image, [])
  const metadata = { ...scan, requestedImage: reloader.image }
  const images = [`ghcr.io/stakater/reloader@${digest}`]
  for (const records of [
    saved(target, images, null),
    saved(target, images, { ...metadata, requestedImage: 'ghcr.io/stakater/reloader:v0.0.1' }),
    saved(target, images, { ...metadata, platform: 'linux/arm64' }),
    saved(target, images, { ...metadata, verified: true }),
    saved(target, images, { ...metadata, sbomRepo: 'registry.example/sboms' }),
    saved(target, [reloader.image, provisioner.image], metadata),
    saved(target, images, metadata, 'local'),
  ]) {
    expect(projectImage(reloader.image, records).conflict).toBe(true)
  }
  expect(projectImage(reloader.image, saved('other', images, metadata)).existing).toBeUndefined()
})

it('resolves tagged images, official Docker Hub shortcuts and digest pins under the selected registry', () => {
  expect(imageReference('docker.io', ' alpine:3.21 ')).toBe('docker.io/library/alpine:3.21')
  expect(imageReference('docker.io', 'rancher/local-path-provisioner:v0.0.38')).toBe(
    provisioner.image,
  )
  expect(imageReference('ghcr.io', 'stakater/reloader:v1.4.25')).toBe(reloader.image)
  expect(imageReference('example.azurecr.io', `team/web/api@${digest}`)).toBe(
    `example.azurecr.io/team/web/api@${digest}`,
  )
  expect(projectImage(reloader.image, []).target).toBe('stakater/reloader-v1.4.25')
  expect(projectImage('ghcr.io/org/api:RC1', []).target).not.toBe(
    projectImage('docker.io/org/api:RC1', []).target,
  )
})

it('rejects other registries, unversioned paths, embedded credentials and malformed digests', () => {
  for (const path of [
    'example.org/api:tag',
    'org/api',
    'org/../api:v1',
    'user:pass@org/api:v1',
    'host:123/api:v1',
    'org/api@sha256:abcd',
    'api=x/y:tag',
    'org/UPPER:tag',
    '/api:tag',
  ]) {
    expect(imageReference('ghcr.io', path)).toBeUndefined()
  }
})
