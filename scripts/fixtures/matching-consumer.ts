/* A program outside this repository, which matching-package.test.ts runs against the packed tarball. */
import { readFileSync } from 'node:fs'

import {
  extractNodeRuntimes,
  findingKey,
  firstFix,
  matchPackages,
  normalizeSbomForOsv,
  parseMitreCve,
} from '@visorian/bomscan-matching'
import type { ImageInput, MatchResult, NodeAdvisory } from '@visorian/bomscan-matching'

interface Input {
  readonly images: readonly ImageInput[]
  readonly osv: unknown
  readonly cve: unknown
}

function isInput(value: unknown): value is Input {
  return typeof value === 'object' && value !== null && 'images' in value && 'osv' in value
}

const input: unknown = JSON.parse(readFileSync(0, 'utf8'))
if (!isInput(input)) {
  throw new TypeError('Expected images and the output of OSV-Scanner.')
}
const advisory: NodeAdvisory | null = parseMitreCve(input.cve)
const result: MatchResult = matchPackages({
  images: input.images,
  nodeAdvisories: advisory === null ? [] : [advisory],
  osv: input.osv,
})

process.stdout.write(
  JSON.stringify({
    findings: result.findings.map((finding) => ({
      fix: firstFix(finding),
      key: findingKey(finding),
      locations: finding.locations,
      severity: finding.severity,
    })),
    normalized: input.images.map((image) => normalizeSbomForOsv(image.sbom)),
    runtimes: extractNodeRuntimes(input.images).map((runtime) => runtime.version),
    unmatched: result.unmatched,
  }),
)
