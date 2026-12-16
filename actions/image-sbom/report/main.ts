/*
 * The report step's entry point. The action runs it with Node's type stripping from the action's
 * own download of this repository, which brings every module it imports and needs no install.
 */
import { appendFileSync } from 'node:fs'

import { ContractError } from './contract.ts'
import { command, runReport } from './run.ts'

try {
  const result = await runReport(process.env)
  if (result.annotation !== null) {
    console.log(result.annotation)
  }
  const outputs = process.env['GITHUB_OUTPUT'] ?? ''
  if (outputs !== '') {
    appendFileSync(
      outputs,
      Object.entries(result.outputs)
        .map(([name, value]) => `${name}=${value}\n`)
        .join(''),
    )
  }
  process.exitCode = result.exitCode
} catch (error) {
  if (!(error instanceof ContractError)) {
    throw error
  }
  console.log(command('error', `image-sbom report: ${error.message}`))
  process.exitCode = 1
}
