/*
 * The GitHub REST calls a report makes with the caller's workflow token: every page of the
 * repository's Dependabot alerts, the default branch and its head, and the SARIF upload and its
 * processing status. The token goes only to the API origin the runner names; a pagination link to
 * any other place stops the read. Failures become Reasons that say what to fix, never the token or
 * a response body.
 */
import { gzipSync } from 'node:zlib'

import { array, boolean, fields, number, oneOf, parse, string } from '../../../shared/json.ts'
import { parseAlert } from './alerts.ts'
import type { DependabotAlert } from './alerts.ts'
import type { Reason } from './contract.ts'
import type { AlertsRead } from './select.ts'

const REPO_ID = /^\d+$/u
const WORKFLOW = /\/\.github\/workflows\/(?<file>[^/]+)@refs\/heads\//u
const TIMEOUT = 30_000
const MAX_PAGES = 100
const PER_PAGE = 100
const NEXT = /<(?<url>[^>]+)>;\s*rel="next"/u

interface SarifState {
  readonly status: 'pending' | 'complete' | 'failed'
  readonly errors: readonly string[]
}

/** The calls a publication makes, so tests can stand in for GitHub. */
interface Publisher {
  readonly repository: () => Promise<{ defaultBranch: string; fork: boolean }>
  readonly latestRun: (branch: string, sha: string) => Promise<string>
  readonly branchHead: (branch: string) => Promise<string>
  readonly uploadSarif: (upload: {
    readonly commitSha: string
    readonly ref: string
    readonly sarif: string
  }) => Promise<string>
  readonly sarifStatus: (id: string) => Promise<SarifState>
}

interface GitHub extends Publisher {
  readonly dependabotAlerts: () => Promise<AlertsRead>
}

/** A failed call, with its status when GitHub answered. */
class GitHubError extends Error {
  public readonly status: number | null
  public readonly rateLimited: boolean

  public constructor(message: string, status: number | null, rateLimited: boolean) {
    super(message)
    this.name = 'GitHubError'
    this.status = status
    this.rateLimited = rateLimited
  }
}

function failed(code: Reason['code'], message: string): AlertsRead {
  return { ok: false, reason: { code, message } }
}

/** What a failed alert read means for the comparison. */
function alertFailure(error: unknown, page: number): AlertsRead {
  if (!(error instanceof GitHubError)) {
    return failed(
      'dependabot-unavailable',
      'A Dependabot alert has a shape bomscan does not read, so the comparison is not complete.',
    )
  }
  if (error.rateLimited) {
    return failed(
      'dependabot-rate-limited',
      'GitHub rate-limited the Dependabot alert read. A later run can compare again.',
    )
  }
  if (error.status === 401 || error.status === 403 || error.status === 404) {
    return failed(
      'dependabot-permission',
      `GitHub refused the Dependabot alerts (${String(error.status)}). Grant the job vulnerability-alerts: read and enable Dependabot alerts for the repository.`,
    )
  }
  return page > 0
    ? failed(
        'dependabot-interrupted',
        `Reading the Dependabot alerts stopped after ${String(page)} page(s): ${error.message}`,
      )
    : failed('dependabot-unavailable', `The Dependabot alerts could not be read: ${error.message}`)
}

/** The API of the runner's GitHub for one repository, with the workflow token. */
function gitHub(
  api: string,
  repository: string,
  token: string,
  repositoryId: string,
  workflowRef: string,
): GitHub {
  const base = new URL(api.endsWith('/') ? api : `${api}/`)
  const url = (path: string): URL => new URL(`repos/${repository}/${path}`, base)

  async function request(
    target: URL,
    init: { readonly method?: string; readonly body?: string } = {},
  ): Promise<Response> {
    if (target.origin !== base.origin) {
      throw new GitHubError('a link pointed to another origin.', null, false)
    }
    let response: Response
    try {
      response = await fetch(target, {
        ...init,
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${token}`,
          ...(init.body === undefined ? {} : { 'Content-Type': 'application/json' }),
          'X-GitHub-Api-Version': '2022-11-28',
        },
        redirect: 'error',
        signal: AbortSignal.timeout(TIMEOUT),
      })
    } catch (error) {
      throw new GitHubError(
        `GitHub could not be reached (${error instanceof Error ? error.name : 'unknown error'}).`,
        null,
        false,
      )
    }
    if (!response.ok) {
      await response.body?.cancel()
      const limited =
        response.status === 429 ||
        (response.status === 403 &&
          (response.headers.get('x-ratelimit-remaining') === '0' ||
            response.headers.has('retry-after')))
      throw new GitHubError(`GitHub answered ${String(response.status)}.`, response.status, limited)
    }
    return response
  }

  async function json(
    target: URL,
    init?: { readonly method?: string; readonly body?: string },
  ): Promise<ReadonlyMap<string, unknown>> {
    const response = await request(target, init)
    return fields(parse(await response.text()))
  }

  const first = url('dependabot/alerts')
  first.searchParams.set('state', 'auto_dismissed,dismissed,fixed,open')
  first.searchParams.set('per_page', String(PER_PAGE))

  /** The alerts from `page` on, after the alerts `read` on earlier pages. */
  async function alertsFrom(
    target: URL,
    page: number,
    read: readonly DependabotAlert[],
  ): Promise<AlertsRead> {
    if (page === MAX_PAGES) {
      return failed(
        'dependabot-interrupted',
        `The repository has more than ${String(MAX_PAGES * PER_PAGE)} Dependabot alerts, more than a report reads.`,
      )
    }
    let alerts: DependabotAlert[]
    let link: string | undefined
    try {
      const response = await request(target)
      link = NEXT.exec(response.headers.get('link') ?? '')?.groups?.['url']
      alerts = array(parse(await response.text())).map((alert) => parseAlert(alert))
    } catch (error) {
      return alertFailure(error, page)
    }
    if (link === undefined) {
      return { alerts: [...read, ...alerts], ok: true }
    }
    const next = URL.parse(link)
    const numeric = new URL(`repositories/${repositoryId}/dependabot/alerts`, base)
    if (
      next?.origin !== first.origin ||
      (next.pathname !== first.pathname &&
        (!REPO_ID.test(repositoryId) || next.pathname !== numeric.pathname))
    ) {
      return failed(
        'dependabot-interrupted',
        'A pagination link left the Dependabot alerts endpoint, so the read stopped.',
      )
    }
    return await alertsFrom(next, page + 1, [...read, ...alerts])
  }

  return {
    branchHead: async (branch) => {
      const ref = await json(url(`git/ref/heads/${encodeURIComponent(branch)}`))
      return string(fields(ref.get('object')).get('sha'))
    },
    repository: async () => {
      const repo = await json(new URL(`repos/${repository}`, base))
      return { defaultBranch: string(repo.get('default_branch')), fork: boolean(repo.get('fork')) }
    },
    latestRun: async (branch, sha) => {
      const workflow = WORKFLOW.exec(workflowRef)?.groups?.['file']
      if (workflow === undefined) {
        throw new Error('Cannot identify the publishing workflow.')
      }
      const target = url(`actions/workflows/${encodeURIComponent(workflow)}/runs`)
      target.search = new URLSearchParams({ branch, head_sha: sha, per_page: '1' }).toString()
      const [latest] = array((await json(target)).get('workflow_runs'))
      return String(number(fields(latest).get('id')))
    },
    dependabotAlerts: async () => await alertsFrom(first, 0, []),
    sarifStatus: async (id) => {
      const data = await json(url(`code-scanning/sarifs/${encodeURIComponent(id)}`))
      const errors = data.get('errors')
      return {
        errors: Array.isArray(errors) ? errors.map(String) : [],
        status: oneOf(data.get('processing_status'), ['pending', 'complete', 'failed'] as const),
      }
    },
    uploadSarif: async (upload) => {
      const body = JSON.stringify({
        commit_sha: upload.commitSha,
        ref: upload.ref,
        sarif: gzipSync(upload.sarif).toString('base64'),
        tool_name: 'Bomscan',
        validate: true,
      })
      return string((await json(url('code-scanning/sarifs'), { body, method: 'POST' })).get('id'))
    },
  }
}

export { gitHub, GitHubError }
export type { GitHub, Publisher, SarifState }
