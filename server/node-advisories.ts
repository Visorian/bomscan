/*
 * Downloads the Node.js core advisories that @visorian/bomscan-matching matches: the historical
 * index from nodejs/security-wg, supplemented with recent Node.js CVEs from the OpenJS Foundation
 * CNA RSS feed and MITRE's CVE Services API so newly published advisories match immediately even
 * before security-wg merges its index update.
 */
import { parseMitreCve, parseOpenJsFeed, parseSecurityWgIndex } from '@visorian/bomscan-matching'
import type { NodeAdvisory } from '@visorian/bomscan-matching'

import { parse } from '../shared/json.ts'

const SECURITY_WG_URL =
  'https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json'
const OPENJS_FEED_URL = 'https://cna.openjsf.org/feed.xml'
const MITRE_CVE_BASE_URL = 'https://cveawg.mitre.org/api/cve/'

const CACHE_TTL_MS = 60 * 60 * 1000
const FAILURE_TTL_MS = 60 * 1000
const REQUEST_TIMEOUT_MS = 30_000
const MAX_FEED_BYTES = 16 * 1024 * 1024
const CVE_CONCURRENCY = 6

/** Provides Node.js core advisories for matching; defaults to the cached live feeds. */
type NodeAdvisorySource = (signal?: AbortSignal) => Promise<readonly NodeAdvisory[]>

function requestSignal(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  return signal === undefined ? timeout : AbortSignal.any([signal, timeout])
}

async function readBoundedText(response: Response, url: string, limit: number): Promise<string> {
  const header = response.headers.get('content-length')
  if (header !== null) {
    const declared = Number(header)
    if (Number.isFinite(declared) && declared > limit) {
      await response.body?.cancel()
      throw new Error(`Node.js advisory feed ${url} exceeds ${limit} bytes.`)
    }
  }
  if (response.body === null) {
    return ''
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let total = 0
  let text = ''
  let exceeded = false
  try {
    for (;;) {
      // oxlint-disable-next-line no-await-in-loop -- Stream response chunks sequentially to enforce byte cap.
      const { done, value } = await reader.read()
      if (done) {
        break
      }
      total += value.byteLength
      if (total > limit) {
        exceeded = true
        break
      }
      text += decoder.decode(value, { stream: true })
    }
    if (exceeded) {
      await reader.cancel()
      throw new Error(`Node.js advisory feed ${url} exceeds ${limit} bytes.`)
    }
    return text + decoder.decode()
  } finally {
    reader.releaseLock()
  }
}

async function fetchText(
  request: typeof fetch,
  url: string,
  signal?: AbortSignal,
  maxBytes = MAX_FEED_BYTES,
): Promise<string> {
  const response = await request(url, { signal: requestSignal(signal) })
  if (!response.ok) {
    await response.body?.cancel()
    throw new Error(`Node.js advisory feed ${url} returned HTTP ${response.status}.`)
  }
  return await readBoundedText(response, url, maxBytes)
}

/**
 * Fetches Node.js core advisories from security-wg and supplements them with recent Node.js CVEs
 * published by the OpenJS CNA via MITRE's CVE API. Any network or parse failure throws so callers
 * never treat an unreadable feed as zero vulnerabilities.
 */
async function fetchNodeAdvisories(
  request: typeof fetch = fetch,
  signal?: AbortSignal,
  maxBytes = MAX_FEED_BYTES,
): Promise<NodeAdvisory[]> {
  const [indexText, feedXml] = await Promise.all([
    fetchText(request, SECURITY_WG_URL, signal, maxBytes),
    fetchText(request, OPENJS_FEED_URL, signal, maxBytes),
  ])
  const { advisories, coveredCves } = parseSecurityWgIndex(parse(indexText))
  const missingCves = parseOpenJsFeed(feedXml).filter((cve) => !coveredCves.has(cve))
  if (missingCves.length === 0) {
    return advisories
  }
  const supplemental = new Map<string, NodeAdvisory>()
  const pending = missingCves.values()
  const batchController = new AbortController()
  const batchSignal =
    signal === undefined
      ? batchController.signal
      : AbortSignal.any([signal, batchController.signal])
  const worker = async (): Promise<void> => {
    try {
      for (const cve of pending) {
        batchSignal.throwIfAborted()
        const url = `${MITRE_CVE_BASE_URL}${encodeURIComponent(cve)}`
        // oxlint-disable-next-line no-await-in-loop -- Bound concurrent CVE API requests per worker.
        const body = await fetchText(request, url, batchSignal, maxBytes)
        const parsed = parseMitreCve(parse(body), cve)
        if (parsed !== null) {
          supplemental.set(cve, parsed)
        }
      }
    } catch (error) {
      batchController.abort(error)
      throw error
    }
  }
  await Promise.all(Array.from({ length: Math.min(missingCves.length, CVE_CONCURRENCY) }, worker))
  return [
    ...advisories,
    ...missingCves.flatMap((cve) => {
      const found = supplemental.get(cve)
      return found === undefined ? [] : [found]
    }),
  ]
}

interface NodeAdvisoryCacheOptions {
  readonly load?: NodeAdvisorySource
  readonly now?: () => number
  readonly ttlMs?: number
  readonly failureTtlMs?: number
}

interface InFlightFetch {
  readonly controller: AbortController
  promise: Promise<readonly NodeAdvisory[]>
  waiters: number
}

function toError(value: unknown): Error {
  return value instanceof Error ? value : new Error(String(value))
}

async function ignoreRejection(promise: Promise<unknown>): Promise<void> {
  try {
    await promise
  } catch {
    // Callers observe the rejection directly; this only prevents unhandled rejections after abort.
  }
}

/**
 * Caches successful Node.js advisory fetches (1-hour TTL), deduplicates concurrent callers onto
 * one in-flight fetch, and caches non-abort failures briefly (60s) so an upstream outage fails
 * fast across repositories instead of multiplying timeouts while keeping strict-fail semantics.
 */
function createNodeAdvisoryCache(options: NodeAdvisoryCacheOptions = {}): NodeAdvisorySource {
  const load: NodeAdvisorySource =
    options.load ?? (async (signal) => await fetchNodeAdvisories(fetch, signal))
  const now = options.now ?? (() => Date.now())
  const ttlMs = options.ttlMs ?? CACHE_TTL_MS
  const failureTtlMs = options.failureTtlMs ?? FAILURE_TTL_MS

  let success: { readonly advisories: readonly NodeAdvisory[]; readonly expiresAt: number } | null =
    null
  let failure: { readonly error: unknown; readonly expiresAt: number } | null = null
  let inFlight: InFlightFetch | null = null

  const startFetch = (): InFlightFetch => {
    const controller = new AbortController()
    const started: InFlightFetch = {
      controller,
      promise: Promise.resolve([]),
      waiters: 0,
    }
    inFlight = started
    const run = async (): Promise<readonly NodeAdvisory[]> => {
      try {
        const advisories = await load(controller.signal)
        success = { advisories, expiresAt: now() + ttlMs }
        failure = null
        return advisories
      } catch (error) {
        if (!controller.signal.aborted) {
          failure = { error, expiresAt: now() + failureTtlMs }
        }
        throw error
      } finally {
        if (inFlight?.controller === controller) {
          inFlight = null
        }
      }
    }
    started.promise = run()
    void ignoreRejection(started.promise)
    return started
  }

  return async (signal?: AbortSignal): Promise<readonly NodeAdvisory[]> => {
    signal?.throwIfAborted()
    const current = now()
    if (success !== null && current < success.expiresAt) {
      return success.advisories
    }
    if (failure !== null && current < failure.expiresAt) {
      throw failure.error
    }
    const active = inFlight ?? startFetch()
    active.waiters += 1
    if (signal === undefined) {
      try {
        return await active.promise
      } finally {
        active.waiters -= 1
      }
    }
    let released = false
    const release = (): void => {
      if (released) {
        return
      }
      released = true
      active.waiters -= 1
    }
    const listeners: (() => void)[] = []
    const aborted = new Promise<never>((_resolve, reject) => {
      const onAbort = (): void => {
        release()
        if (active.waiters === 0) {
          if (inFlight === active) {
            inFlight = null
          }
          active.controller.abort(signal.reason)
        }
        reject(toError(signal.reason))
      }
      listeners.push(() => {
        signal.removeEventListener('abort', onAbort)
      })
      signal.addEventListener('abort', onAbort, { once: true })
    })
    try {
      return await Promise.race([active.promise, aborted])
    } finally {
      for (const detach of listeners) {
        detach()
      }
      release()
    }
  }
}

/** Cached live Node.js advisories (1-hour TTL, shared in-flight fetch, 60s failure backoff). */
const cachedNodeAdvisories = createNodeAdvisoryCache()

export {
  cachedNodeAdvisories,
  createNodeAdvisoryCache,
  fetchNodeAdvisories,
  MITRE_CVE_BASE_URL,
  OPENJS_FEED_URL,
  SECURITY_WG_URL,
}
export type { NodeAdvisorySource }
