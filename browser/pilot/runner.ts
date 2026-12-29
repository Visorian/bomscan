import { nodeAlpineDockerfile } from './official.ts'
import { nodeAlpineInputs, runnerAlpine } from './runner-alpine.ts'
import { runnerPnpm } from './runner-pnpm.ts'
import type { RunnerPnpm } from './runner-pnpm.ts'
import { runnerYarn } from './runner-yarn.ts'
import type { YarnRunnerPlan } from './runner-yarn.ts'

export type { YarnRunnerPlan } from './runner-yarn.ts'

export interface RunnerPlan extends RunnerPnpm {
  base: string
  apk: string[]
  removeNpm: boolean
  standalone: boolean
}

const octal = /^[0-7]+[\0 ]*$/u

// Both inputs are guest tar streams. Walk the manifest headers to skip only
// the terminator, never file content or a zero-filled final data block.
// Bomscan indexes the joint tree without extracting it and rejects conflicts.
export function joinRunner(manifests: Uint8Array, root: Uint8Array): Uint8Array<ArrayBuffer> {
  const block = 512
  const decoder = new TextDecoder()
  let offset = 0
  while (offset + 2 * block <= manifests.length) {
    const header = manifests.subarray(offset, offset + block)
    if (header.every((byte) => byte === 0)) {
      if (offset > 0 && manifests.subarray(offset).every((byte) => byte === 0)) {
        const tar = new Uint8Array(offset + root.length)
        tar.set(manifests.subarray(0, offset))
        tar.set(root, offset)
        return tar
      }
      break
    }
    const size = decoder.decode(header.subarray(124, 136))
    if (!octal.test(size)) {
      break
    }
    offset += block * (1 + Math.ceil(Number.parseInt(size, 8) / block))
  }
  throw new Error('Invalid runner manifest archive.')
}

export async function runnerFiles(
  plan: RunnerPlan,
  files: ReadonlyMap<string, Uint8Array>,
  log: (message: string) => void,
): Promise<{
  bytes: Uint8Array<ArrayBuffer>
  scope: string
  copied: string[]
  warnings: string[]
}> {
  const { bytes: manifests, copied, bundlesOmitted } = await runnerPnpm(plan, files, log)
  let scope =
    'Partial runner scan of installed manifests and traced assets. Package lifecycle scripts and full application output are excluded.'
  const warnings: string[] = []
  if (bundlesOmitted) {
    warnings.push('Bundled JavaScript exceeded the runner archive limit and was omitted.')
  } else if (plan.packages.length > 0) {
    scope += ' Checked installed JavaScript for bundled modules.'
  }
  try {
    const base = await runnerAlpine(plan.base, plan.apk, log, plan.removeNpm)
    return {
      copied,
      warnings,
      bytes: joinRunner(manifests, base),
      scope: `${scope} Includes Node and Alpine files reconstructed from ${plan.base}.`,
    }
  } catch (error) {
    log(`Runner base unavailable. ${error instanceof Error ? error.message : String(error)}`)
    return { copied, warnings, bytes: manifests, scope: `${scope} The runner base is missing.` }
  }
}

export async function runnerYarnFiles(
  plan: YarnRunnerPlan,
  files: ReadonlyMap<string, Uint8Array>,
  log: (message: string) => void,
): Promise<{ bytes: Uint8Array<ArrayBuffer>; scope: string }> {
  const recipe = await nodeAlpineDockerfile(plan.base)
  const nodePlan = nodeAlpineInputs(recipe.file)
  if (nodePlan.yarn === undefined) {
    throw new Error(`The official ${plan.base} image does not bundle Yarn.`)
  }
  const manifests = await runnerYarn(plan, files, nodePlan.version, nodePlan.yarn, log)
  const scope =
    'Partial runner scan of verified production Yarn manifests. Package lifecycle scripts and static frontend bundles are excluded.'
  try {
    const base = await runnerAlpine(plan.base, plan.apk, log, plan.removeNpm, plan.upgrade, recipe)
    return {
      bytes: joinRunner(manifests, base),
      scope: `${scope} Includes Node and Alpine files reconstructed from ${plan.base}.`,
    }
  } catch (error) {
    log(`Runner base unavailable. ${error instanceof Error ? error.message : String(error)}`)
    return { bytes: manifests, scope: `${scope} The runner base is missing.` }
  }
}
