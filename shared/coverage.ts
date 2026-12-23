import { array, boolean, fields, optional, string } from './json.ts'

/** Something of an image its inventory lacks. docs/engine.md lists the codes. */
interface CoverageGap {
  readonly code: string
  readonly ecosystem: string | null
  readonly classifier: string | null
}

/** Whether an image's inventory is complete. Null wherever this is optional means unknown. */
export interface Coverage {
  readonly complete: boolean
  readonly gaps: readonly CoverageGap[]
}

/** An image's `coverage` in a bundle, a receipt or bomscan's own API, or null when it has none. */
export function coverageOf(value: unknown): Coverage | null {
  return optional(value, (data) => {
    const coverage = fields(data)
    const complete = boolean(coverage.get('complete'))
    const gaps = array(coverage.get('gaps') ?? []).map((entry): CoverageGap => {
      const gap = fields(entry)
      return {
        classifier: optional(gap.get('classifier'), string),
        code: string(gap.get('code')),
        ecosystem: optional(gap.get('ecosystem'), string),
      }
    })
    if (complete && gaps.length > 0) {
      throw new TypeError('A complete inventory cannot have coverage gaps.')
    }
    return { complete, gaps }
  })
}

/** The gaps in words. A code this version does not know reads like the others. */
function gapsText(gaps: readonly CoverageGap[]): string {
  return gaps
    .map((gap) =>
      [gap.code.replaceAll('-', ' '), gap.ecosystem, gap.classifier]
        .filter((part) => part !== null)
        .join(' '),
    )
    .join(', ')
}

/** Each image known to have an incomplete inventory, with its gaps. Unknown coverage is not listed. */
export function incompleteImages(
  images: readonly { readonly service: string; readonly coverage: Coverage | null }[],
): string[] {
  return images.flatMap(({ coverage, service }) => {
    if (coverage?.complete !== false) {
      return []
    }
    return coverage.gaps.length > 0 ? [`${service} (${gapsText(coverage.gaps)})`] : [service]
  })
}

/** Whether an image's SBOM is complete, in words. */
export function coverageText(coverage: Coverage | null): string {
  if (coverage === null) {
    return 'Unknown. The SBOM does not say whether it is complete.'
  }
  if (coverage.complete) {
    return 'Complete. The cataloger reported no gaps.'
  }
  return coverage.gaps.length > 0
    ? `Incomplete. The SBOM has gaps: ${gapsText(coverage.gaps)}.`
    : 'Incomplete. The SBOM does not name its gaps.'
}
