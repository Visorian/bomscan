import { assembleAlpine } from './runtime.ts'

export interface StaticAlpinePlan {
  readonly base: string
  readonly packages: string[]
  readonly upgrade: boolean
}

const PACKAGE = /^[a-z\d][a-z\d.+_-]*$/u

/**
 * Reconstruct an Alpine final stage that serves static frontend build output
 * with only validated Alpine package changes, without building the frontend.
 */
export async function staticAlpineFiles(
  plan: StaticAlpinePlan,
  log: (message: string) => void,
): Promise<{ bytes: Uint8Array<ArrayBuffer>; scope: string }> {
  if (plan.packages.length > 64 || !plan.packages.every((name) => PACKAGE.test(name))) {
    throw new Error('Invalid static Alpine APK packages.')
  }
  const bytes = await assembleAlpine(
    plan.base,
    plan.packages,
    log,
    async () => {
      // Static frontend assets contain no Alpine or binary package metadata.
    },
    { upgrade: plan.upgrade, inventoryOnly: true },
  )
  const extras =
    plan.upgrade || plan.packages.length > 0 ? ' Alpine package scripts were disabled.' : ''
  return {
    bytes,
    scope: `Package inventory of ${plan.base} reconstructed for a static frontend runtime.${extras} Static web assets and non-package files are excluded.`,
  }
}
