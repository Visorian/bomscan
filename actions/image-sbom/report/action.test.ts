/*
 * The report step as a runner executes it: report.sh from a copy of the repository as GitHub
 * downloads an action, with no installed packages, talking to a stub GitHub API that records every
 * request. No request reaches GitHub.
 */
import { execFile } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { text } from 'node:stream/consumers'
import { fileURLToPath } from 'node:url'
import { gunzipSync } from 'node:zlib'

import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'

import { fields, parse, string } from '../../../shared/json.ts'
import { alert, build } from './fixture.ts'
import type { Built } from './fixture.ts'

const root = fileURLToPath(new URL('../../..', import.meta.url))
const TOKEN = 'workflow-token'
const DOLLAR = '$'
const REPORT_OFF_BY_DEFAULT = / {2}report:\n(?: {4}.*\n)+ {4}default: 'off'\n/u

interface Recorded {
  readonly method: string
  readonly path: string
  readonly authorization: string
  readonly body: string
}

interface Stub {
  readonly url: string
  readonly requests: Recorded[]
  /** Overrides a route's answer: return true when handled. */
  handle: (request: Recorded, response: ServerResponse) => boolean
  head: string
  close: () => Promise<void>
}

function json(
  response: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  response.writeHead(status, { 'content-type': 'application/json', ...headers })
  response.end(JSON.stringify(body))
}

async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve()
    })
  })
  const address = server.address()
  if (address === null || typeof address === 'string') {
    throw new Error('The stub has no TCP address.')
  }
  return `http://127.0.0.1:${String(address.port)}`
}

/** A request's path without its query. */
function pathOf(path: string): string {
  const query = path.indexOf('?')
  return query === -1 ? path : path.slice(0, query)
}

/** A stub of the REST endpoints a report calls, with two pages of Dependabot alerts. */
async function stubGitHub(): Promise<Stub> {
  const requests: Recorded[] = []
  const stub: Stub = {
    close: async () => {
      // Replaced once the server exists.
    },
    handle: () => false,
    head: '',
    requests,
    url: '',
  }
  async function respond(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const recorded = {
      authorization: request.headers.authorization ?? '',
      body: await text(request),
      method: request.method ?? '',
      path: request.url ?? '',
    }
    requests.push(recorded)
    if (stub.handle(recorded, response)) {
      return
    }
    const path = pathOf(recorded.path)
    if (path === '/repos/example/app/dependabot/alerts') {
      if (recorded.path.includes('after=page2')) {
        json(response, 200, [alert({ number: 2, state: 'fixed' })])
      } else {
        json(response, 200, [alert({ name: 'lodash-es', number: 1, state: 'open' })], {
          link: `<${stub.url}/repos/example/app/dependabot/alerts?per_page=100&after=page2>; rel="next"`,
        })
      }
    } else if (path === '/repos/example/app') {
      json(response, 200, { default_branch: 'main', fork: false })
    } else if (path === '/repos/example/app/actions/workflows/build.yml/runs') {
      json(response, 200, { workflow_runs: [{ id: 8 }] })
    } else if (path === '/repos/example/app/git/ref/heads/main') {
      json(response, 200, { object: { sha: stub.head } })
    } else if (path === '/repos/example/app/code-scanning/sarifs' && recorded.method === 'POST') {
      json(response, 202, {
        id: 'upload-47',
        url: `${stub.url}/repos/example/app/code-scanning/sarifs/upload-47`,
      })
    } else if (path === '/repos/example/app/code-scanning/sarifs/upload-47') {
      json(response, 200, { analyses_url: null, errors: null, processing_status: 'complete' })
    } else {
      json(response, 404, { message: 'Not Found' })
    }
  }
  const server = createServer((request, response) => {
    void respond(request, response)
  })
  stub.close = async () => {
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve()
      })
    })
  }
  Object.assign(stub, { url: await listen(server) })
  return stub
}

let download = ''
let github: Stub
const scenarios: Built[] = []

beforeAll(async () => {
  // GitHub downloads the whole repository for an action; nothing is installed in it.
  download = mkdtempSync(join(tmpdir(), 'bomscan-action-download-'))
  for (const path of ['actions', 'shared', 'server', 'package.json']) {
    cpSync(join(root, path), join(download, path), {
      filter: (source) =>
        !source.includes('node_modules') && !source.includes(join('server', 'fixtures')),
      recursive: true,
    })
  }
  github = await stubGitHub()
})

afterEach(() => {
  github.requests.splice(0)
  github.handle = () => false
  for (const input of scenarios.splice(0)) {
    rmSync(input.directory, { force: true, recursive: true })
  }
})

afterAll(async () => {
  await github.close()
  rmSync(download, { force: true, recursive: true })
})

interface StepResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  readonly outputs: ReadonlyMap<string, string>
  readonly summary: string
}

async function step(input: Built, env: Record<string, string>): Promise<StepResult> {
  const outputFile = join(input.directory, 'github-output')
  const summaryFile = join(input.directory, 'step-summary.md')
  writeFileSync(outputFile, '')
  writeFileSync(summaryFile, '')
  const result = await new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    execFile(
      'bash',
      [join(download, 'actions/image-sbom/report.sh')],
      {
        env: {
          BOMSCAN_REPORT_POLL_MS: '1',
          BUILD_SHA: input.sha,
          BUNDLE: input.bundle,
          ENGINE_TOKEN: 'engine-token',
          GITHUB_API_URL: github.url,
          GITHUB_EVENT_NAME: 'push',
          GITHUB_OUTPUT: outputFile,
          GITHUB_REF: 'refs/heads/main',
          GITHUB_REPOSITORY: 'example/app',
          GITHUB_SHA: input.sha,
          GITHUB_REPOSITORY_ID: '99',
          GITHUB_RUN_ID: '8',
          GITHUB_WORKFLOW_REF: 'example/app/.github/workflows/build.yml@refs/heads/main',
          GITHUB_STEP_SUMMARY: summaryFile,
          HOME: input.directory,
          PATH: process.env['PATH'] ?? '',
          REPORT_EVIDENCE: input.evidence,
          REPORT_FINDINGS: input.findings,
          REPORT_SCOPE: 'production',
          REPORT_SERVICES: JSON.stringify(input.services),
          REPORT_TOKEN: TOKEN,
          RUNNER_TEMP: input.directory,
          SOURCE_ROOT: input.root,
          ...env,
        },
        timeout: 60_000,
      },
      (error, stdout, stderr) => {
        let code = 0
        if (error !== null) {
          code = typeof error.code === 'number' ? error.code : 1
        }
        resolve({ code, stderr, stdout })
      },
    )
  })
  const outputs = new Map(
    readFileSync(outputFile, 'utf8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line): [string, string] => [
        line.slice(0, line.indexOf('=')),
        line.slice(line.indexOf('=') + 1),
      ]),
  )
  return { ...result, outputs, summary: readFileSync(summaryFile, 'utf8') }
}

function scenario(): Built {
  const input = build()
  scenarios.push(input)
  github.head = input.sha
  return input
}

function routes(): string[] {
  return github.requests.map((request) => `${request.method} ${pathOf(request.path)}`)
}

describe('report step on a clean runner', { timeout: 60_000 }, () => {
  it('previews from the downloaded action without an install, reading every alert page and writing nothing', async () => {
    const input = scenario()
    const result = await step(input, { REPORT: 'preview' })
    expect(result.stderr).toBe('')
    expect(result.code).toBe(0)
    expect(result.outputs.get('report-decision')).toBe('would-publish')
    expect(result.outputs.get('report-results')).toBe('4')
    expect(routes()).toStrictEqual([
      'GET /repos/example/app/dependabot/alerts',
      'GET /repos/example/app/dependabot/alerts',
    ])
    expect(github.requests.every((request) => request.authorization === `Bearer ${TOKEN}`)).toBe(
      true,
    )
    expect(result.summary).toContain('## Bomscan findings preview')
    expect(result.summary).toContain('`bomscan-images/production/`')
    const sarif = readFileSync(result.outputs.get('report-path') ?? '', 'utf8')
    expect(sarif).toContain('"name": "osv-scanner"')
  })

  it('uploads the previewed SARIF once with the workflow token from a trusted push', async () => {
    const input = scenario()
    const preview = await step(input, { REPORT: 'preview' })
    const previewed = readFileSync(preview.outputs.get('report-path') ?? '', 'utf8')
    github.requests.splice(0)

    const result = await step(input, { REPORT: 'complementary' })
    expect(result.code).toBe(0)
    expect(result.outputs.get('report-decision')).toBe('published')
    expect(result.outputs.get('sarif-id')).toBe('upload-47')
    expect(routes()).toStrictEqual([
      'GET /repos/example/app/dependabot/alerts',
      'GET /repos/example/app/dependabot/alerts',
      'GET /repos/example/app',
      'GET /repos/example/app/actions/workflows/build.yml/runs',
      'GET /repos/example/app/git/ref/heads/main',
      'POST /repos/example/app/code-scanning/sarifs',
      'GET /repos/example/app/code-scanning/sarifs/upload-47',
    ])
    expect(github.requests.every((request) => request.authorization === `Bearer ${TOKEN}`)).toBe(
      true,
    )
    const upload = fields(
      parse(github.requests.find((request) => request.method === 'POST')?.body ?? '{}'),
    )
    expect(upload.get('commit_sha')).toBe(input.sha)
    expect(upload.get('ref')).toBe('refs/heads/main')
    expect(gunzipSync(Buffer.from(string(upload.get('sarif')), 'base64')).toString('utf8')).toBe(
      previewed,
    )
  })

  it('withholds pushes to a fork and superseded runs of the same commit', async () => {
    const input = scenario()
    github.handle = (request, response) => {
      if (request.path !== '/repos/example/app') {
        return false
      }
      json(response, 200, { default_branch: 'main', fork: true })
      return true
    }
    const fork = await step(input, { REPORT: 'complementary' })
    github.handle = () => false
    const older = await step(input, { REPORT: 'complementary', GITHUB_RUN_ID: '7' })
    expect(fork.outputs.get('report-reasons')).toBe('fork')
    expect(older.outputs.get('report-reasons')).toBe('superseded-run')
    expect(github.requests.some((request) => request.method === 'POST')).toBe(false)
  })

  it('reads numeric repository pagination links for the caller', async () => {
    const input = scenario()
    github.handle = (request, response) => {
      if (request.path.startsWith('/repositories/99/dependabot/alerts')) {
        json(response, 200, [alert({ number: 2, state: 'open' })])
      } else {
        json(response, 200, [], {
          link: `<${github.url}/repositories/99/dependabot/alerts?after=x>; rel="next"`,
        })
      }
      return true
    }
    const report = await step(input, { REPORT: 'preview' })
    expect(report.outputs.get('report-decision')).toBe('would-publish')
    expect(report.outputs.get('report-results')).toBe('3')
  })

  it('withholds without a write when the alerts are refused, rate-limited or cut off', async () => {
    const input = scenario()
    const answers: [string, (request: Recorded, response: ServerResponse) => boolean][] = [
      [
        'dependabot-permission',
        (_request, response) => {
          json(response, 403, { message: 'Resource not accessible by integration' })
          return true
        },
      ],
      [
        'dependabot-rate-limited',
        (_request, response) => {
          json(
            response,
            403,
            { message: 'API rate limit exceeded' },
            { 'x-ratelimit-remaining': '0' },
          )
          return true
        },
      ],
      [
        'dependabot-rate-limited',
        (_request, response) => {
          json(response, 429, { message: 'secondary rate limit' }, { 'retry-after': '60' })
          return true
        },
      ],
      [
        'dependabot-interrupted',
        (request, response) => {
          if (!request.path.includes('after=page2')) {
            return false
          }
          json(response, 502, { message: 'Bad Gateway' })
          return true
        },
      ],
    ]
    // One run after another, since each answer is the stub's state.
    const results = await answers.reduce<Promise<string[][]>>(async (previous, [, handle]) => {
      const done = await previous
      github.requests.splice(0)
      github.handle = handle
      const result = await step(input, { REPORT: 'complementary' })
      return [
        ...done,
        [
          String(result.code),
          result.outputs.get('report-decision') ?? '',
          result.outputs.get('report-reasons') ?? '',
          result.outputs.get('report-complete') ?? '',
          String(result.stdout.includes('::warning title=Bomscan report::Publication withheld')),
          ...routes().filter(
            (route) => !route.startsWith('GET /repos/example/app/dependabot/alerts'),
          ),
        ],
      ]
    }, Promise.resolve([]))
    expect(results).toStrictEqual(
      answers.map(([reason]) => ['0', 'withheld', reason, 'false', 'true']),
    )
  })

  it('never sends the token to a pagination link on another origin', async () => {
    const elsewhere = await stubGitHub()
    try {
      const input = scenario()
      github.handle = (request, response) => {
        if (!request.path.startsWith('/repos/example/app/dependabot/alerts')) {
          return false
        }
        json(response, 200, [], {
          link: `<${elsewhere.url}/repos/example/app/dependabot/alerts?after=x>; rel="next"`,
        })
        return true
      }
      const result = await step(input, { REPORT: 'preview' })
      expect(result.outputs.get('report-reasons')).toBe('dependabot-interrupted')
      expect(elsewhere.requests).toStrictEqual([])
    } finally {
      await elsewhere.close()
    }
  })

  it('fails the step when GitHub rejects the upload', async () => {
    const input = scenario()
    github.handle = (request, response) => {
      if (request.method !== 'POST') {
        return false
      }
      json(response, 403, {
        message: 'Advanced Security must be enabled for this repository to use code scanning.',
      })
      return true
    }
    const result = await step(input, { REPORT: 'complementary' })
    expect(result.code).toBe(1)
    expect(result.outputs.get('report-decision')).toBe('rejected')
    expect(result.stdout).toContain('::error title=Bomscan report::GitHub rejected the upload')
    expect(result.summary).toContain('GitHub did not accept the upload: GitHub answered 403.')
  })

  it('fails on a broken input contract and on a runner without Node.js 24', async () => {
    const input = scenario()
    const invalid = await step(input, { REPORT: 'yes' })
    expect(invalid.code).toBe(1)
    expect(invalid.stdout).toContain('report must be off, preview or complementary')
    const missing = await step(input, { REPORT: 'preview', REPORT_FINDINGS: '' })
    expect(missing.code).toBe(1)
    expect(missing.stdout).toContain('REPORT_FINDINGS is required')
    const noNode = await step(input, { PATH: '/nonexistent', REPORT: 'preview' })
    expect(noNode.code).not.toBe(0)
    expect(github.requests).toStrictEqual([])
  })
})

describe('action.yml', () => {
  it('keeps reporting off by default, after the artifact upload, with its own token', () => {
    const action = readFileSync(join(root, 'actions/image-sbom/action.yml'), 'utf8')
    expect(action).toMatch(REPORT_OFF_BY_DEFAULT)
    expect(action).toContain(`if: ${DOLLAR}{{ inputs.report != 'off' }}`)
    expect(action.indexOf('id: report')).toBeGreaterThan(action.indexOf('id: upload'))
    const reportStep = action.slice(action.indexOf('id: report'))
    expect(reportStep).toContain(`REPORT_TOKEN: ${DOLLAR}{{ github.token }}`)
    expect(reportStep).not.toContain('ENGINE_TOKEN')
    expect(reportStep).not.toContain('inputs.token')
    const collectStep = action.slice(action.indexOf('id: sboms'), action.indexOf('id: upload'))
    expect(collectStep).not.toContain('REPORT')
  })
})
