import type { ImportedTargetSummary } from '../../server/import-targets.ts'
import { fields } from '../../shared/json.ts'

// Use the publisher's chart or deployment image. Repository names alone do not identify
// the publishing registry, version prefix or which component of a chart to scan.
const releaseImages = [
  {
    repository: 'stakater/reloader',
    component: 'Reloader controller',
    image: 'ghcr.io/stakater/reloader:v1.4.25',
  },
  {
    repository: 'rancher/local-path-provisioner',
    component: 'Local Path Provisioner',
    image: 'docker.io/rancher/local-path-provisioner:v0.0.38',
  },
  {
    repository: 'kyverno/kyverno',
    component: 'Kyverno admission controller',
    image: 'ghcr.io/kyverno/kyverno:v1.20.0',
  },
  {
    repository: 'kedacore/keda',
    component: 'KEDA operator',
    image: 'ghcr.io/kedacore/keda:2.21.1',
  },
  {
    repository: 'external-secrets/external-secrets',
    component: 'External Secrets operator',
    image: 'ghcr.io/external-secrets/external-secrets:v2.15.0',
  },
] as const

// Keep the registry separate from the path so an unsupported host cannot be
// interpreted as a repository under the currently selected registry.
const repositoryPart = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/u
const version = /(?:@sha256:[a-f0-9]{64}|:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})$/u

function imageReference(registry: string, input: string): string | undefined {
  const path = input.trim()
  const suffix = version.exec(path)
  if (!suffix) {
    return undefined
  }
  const parts = path.slice(0, suffix.index).split('/')
  if (
    (parts.length > 1 && (parts[0]?.includes('.') === true || parts[0] === 'localhost')) ||
    parts.some((part) => !repositoryPart.test(part))
  ) {
    return undefined
  }
  if (parts.length === 1 && registry === 'docker.io') {
    return `docker.io/library/${path}`
  }
  return `${registry}/${path}`
}

interface ProjectImage {
  readonly target: string
  readonly existing: ImportedTargetSummary | undefined
  readonly conflict: boolean
}

function projectImage(image: string, targets: readonly ImportedTargetSummary[]): ProjectImage {
  // Retain existing targets for the curated releases. Include the host for custom
  // images so the same path on two registries can be scanned independently.
  const project = releaseImages.find((item) => item.image === image)
  const target = project
    ? `${project.repository}-${image.slice(image.lastIndexOf(':') + 1)}`
    : image
        .toLowerCase()
        .replace('@sha256:', '-sha256-')
        .replace(':', '-')
        .replaceAll(/\.{2,}/gu, '-')
  const existing = targets.find((item) => item.name === target)
  // Resolution replaces tags with digests, even for two releases in the same repository.
  const metadata = fields(existing?.metadata ?? {})
  const conflict =
    existing !== undefined &&
    (existing.kind !== 'oci' ||
      existing.images.length !== 1 ||
      metadata.get('requestedImage') !== image ||
      metadata.get('platform') !== 'linux/amd64' ||
      metadata.get('verified') !== false ||
      metadata.get('scanMissing') !== true ||
      metadata.has('sbomRepo'))
  return { target, existing, conflict }
}

export { imageReference, projectImage, releaseImages }
