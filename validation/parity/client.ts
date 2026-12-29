import { directFindings, UNAVAILABLE } from '../../browser/loader/advisories.ts'
import { buildProject } from '../../browser/loader/build.ts'
import { buildTarget } from '../../browser/loader/direct-target.ts'
import { matchPackages } from '../../browser/loader/scan.ts'
import type { BuildRequest } from '../../shared/findings-model.ts'
import { array, fields, parse, string } from '../../shared/json.ts'
import { coordinates, embeddedComponents, report } from './comparison.ts'
import type { Result } from './comparison.ts'

const quiet = () => {
  /* The runner reports each completed project. */
}

async function run(): Promise<Result> {
  const config = fields(parse(await (await fetch('/request')).text()))
  const request: BuildRequest = {
    repository: string(config.get('repository')),
    entry: string(config.get('entry')),
    ref: string(config.get('ref')),
    directory: '',
    scripts: 'auto',
    pythonVersion: '3.14.10',
  }
  const workspace = config.get('workspace')
  const binary = config.get('binary')
  const input =
    typeof binary === 'string' ? new File([await (await fetch('/binary')).blob()], binary) : request
  const { signal } = new AbortController()
  const result = await buildProject(
    input,
    signal,
    quiet,
    (_, answer) => {
      answer(false)
    },
    (options, choose) => {
      choose(options.find((o) => o.path === workspace)?.path ?? '')
    },
  )
  if (!(input instanceof File) && result.sha !== request.ref) {
    throw new Error('Wrong browser revision')
  }
  if (result.workspace !== workspace) {
    throw new Error('Wrong workspace')
  }
  const target = await buildTarget('parity', result)
  // Cargo.lock always reports partial coverage across targets and features.
  const gap = target.repository.imageError
  if (gap !== null && !(request.entry === 'Cargo.lock' && gap === result.outputs[0]?.scope)) {
    throw new Error(gap)
  }
  const sboms = await Promise.all(
    result.outputs.map(async (output) => {
      if (!output.sbom) {
        throw new Error(output.scope)
      }
      return parse(await output.sbom.text())
    }),
  )
  const response = await fetch('/offline', { method: 'POST', body: JSON.stringify(sboms) })
  const replay = fields(parse(await response.text()))
  const records = new Map<string, unknown>()
  const matches = await matchPackages(target.packages, signal, quiet, async (_, init) => {
    const queries = array(fields(parse(await new Response(init.body).text())).get('queries'))
    return Response.json({
      results: queries.map((query) => {
        const entry = fields(query)
        const pkg = fields(entry.get('package'))
        const key = coordinates({
          name: string(pkg.get('name')),
          ecosystem: string(pkg.get('ecosystem')),
          version: string(entry.get('version')),
        })
        const vulns = array(replay.get(key) ?? []).map((record) => {
          const id = string(fields(record).get('id'))
          records.set(id, record)
          return { id }
        })
        return { vulns }
      }),
    })
  })
  const findings = await directFindings(request.repository, matches, signal, quiet, async (url) =>
    Response.json(records.get(decodeURIComponent(url.split('/').at(-1) ?? ''))),
  )
  if (findings.some((f) => f.summary === UNAVAILABLE)) {
    throw new Error('Incomplete browser match')
  }
  return {
    ...report(
      result.outputs.map((o) => o.scope),
      target.packages,
      findings,
      sboms,
    ),
    ...(input instanceof File
      ? { embedded: sboms.flatMap((sbom) => embeddedComponents(sbom)) }
      : {}),
    partial: gap !== null,
  }
}

const result = await run().catch((error: unknown) => ({ error: String(error) }))
await fetch('/result', { method: 'POST', body: JSON.stringify(result) })
