/*
 * The SARIF 2.1.0 report of a selection's candidates. Its bytes depend only on the candidates:
 * groups and images arrive sorted. Digests appear only in the evidence. Each fingerprint hashes
 * the rule, the package, the file and the evidence text, so a line that moves keeps its alert.
 */
import { createHash } from 'node:crypto'

import { family, normalizedName } from '../../../packages/matching/src/package-identity.ts'
import { plainText } from './contract.ts'
import type { Group } from './select.ts'

const MAX_SUMMARY = 500
const SEVERITY_SCORE = { critical: '9.5', high: '8.0' } as const

/** The SARIF category, one per repository and declared scope. */
function category(scope: string): string {
  return `bomscan-images/${scope}/`
}

function clean(text: string, limit: number): string {
  const plain = plainText(text).trim()
  return plain.length > limit ? `${plain.slice(0, limit - 1)}…` : plain
}

/** The scanner whose results the report rests on, credited as a tool extension. */
interface Scanner {
  readonly name: string
  readonly version: string
}

function score(group: Group): string {
  return group.severity === 'critical' ? SEVERITY_SCORE.critical : SEVERITY_SCORE.high
}

function remediation(group: Group): string {
  if (group.soleFix !== null) {
    return `Update ${group.name} to ${group.soleFix} or later.`
  }
  return group.fixed.length > 0
    ? `OSV lists fixed versions ${group.fixed.join(', ')}; pick the one after the installed version.`
    : 'No fixed version is published yet.'
}

function message(group: Group, scanner: Scanner): string {
  const services = group.services.join(', ')
  const versions = group.versions.join(', ')
  return clean(
    `${group.name} ${versions} (${group.ecosystem}) in image service(s) ${services} is affected by ${group.advisory}. ${remediation(group)} Found in ${scanner.name} ${scanner.version} results for the image bundle, at the source location the workflow's evidence names.`,
    2000,
  )
}

function fingerprintBase(group: Group, scope: string): string {
  const location = group.location
  return createHash('sha256')
    .update(
      [
        'bomscan/v1',
        scope,
        group.advisory,
        family(group.ecosystem),
        normalizedName(group.ecosystem, group.name),
        location?.path ?? '',
        location?.text ?? '',
      ].join('\u0000'),
    )
    .digest('hex')
}

/** The SARIF document of the candidates, as its exact bytes. */
function sarifOf(groups: readonly Group[], scope: string, scanner: Scanner): string {
  const candidates = groups.filter(
    (group) => group.outcome === 'candidate' && group.location !== null,
  )
  const rules = new Map<string, Group[]>()
  for (const group of candidates) {
    rules.set(group.advisory, [...(rules.get(group.advisory) ?? []), group])
  }
  const seen = new Map<string, number>()
  const results = candidates.map((group) => {
    const base = fingerprintBase(group, scope)
    const ordinal = (seen.get(base) ?? 0) + 1
    seen.set(base, ordinal)
    return {
      ruleId: group.advisory,
      level: 'error',
      message: { text: message(group, scanner) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri:
                group.location?.path
                  .split('/')
                  .map((part) => encodeURIComponent(part))
                  .join('/') ?? '',
              uriBaseId: '%SRCROOT%',
            },
            region: { startLine: group.location?.line ?? 1 },
          },
        },
      ],
      partialFingerprints: { primaryLocationLineHash: `${base.slice(0, 16)}:${String(ordinal)}` },
      properties: {
        ecosystem: group.ecosystem,
        images: group.images,
        package: group.name,
        versions: group.versions,
        services: group.services,
        fixedVersions: group.fixed,
      },
    }
  })
  const document = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Bomscan',
            informationUri: 'https://github.com/Visorian/bomscan',
            rules: [...rules.entries()].map(([id, members]) => {
              const severe = members.find((group) => group.severity === 'critical') ?? members[0]
              const summary = clean(
                members.find((group) => group.summary !== '')?.summary ?? id,
                MAX_SUMMARY,
              )
              const identifiers = [
                ...new Set(members.flatMap((group) => group.identifiers)),
              ].toSorted()
              return {
                id,
                name: id,
                shortDescription: { text: summary },
                fullDescription: {
                  text: clean(`${summary} (${identifiers.join(', ')})`, 1000),
                },
                helpUri: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
                help: {
                  text: clean(
                    `${id} affects a package that an image of this repository ships. The result points at the manifest or build instruction the source evidence names for it. ${members.map((group) => remediation(group)).join(' ')}`,
                    2000,
                  ),
                },
                defaultConfiguration: { level: 'error' },
                properties: {
                  tags: ['security', 'vulnerability', 'container'],
                  'security-severity': severe === undefined ? SEVERITY_SCORE.high : score(severe),
                  precision: 'high',
                  identifiers,
                },
              }
            }),
          },
          extensions: [{ name: clean(scanner.name, 200), version: clean(scanner.version, 200) }],
        },
        automationDetails: { id: category(scope) },
        results,
      },
    ],
  }
  return `${JSON.stringify(document, null, 2)}\n`
}

export { category, sarifOf }
