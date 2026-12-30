import { onScopeDispose, shallowRef, watch } from 'vue'
import type { ShallowRef } from 'vue'

import type { RefreshActivity, RefreshStatus } from '../../server/refresh.ts'
import { parseFindingsFeed } from '../../shared/findings-model.ts'
import type { FindingsFeed } from '../../shared/findings-model.ts'
import { array, fields, number, optional, string } from '../../shared/json.ts'
import { rememberBuilds } from '../utils/build-scans.ts'
import { apiRequest } from './api-request.ts'

/** What the page shows of the server's refresh: one running now, and the last one's outcome. */
export interface RefreshState {
  readonly running: boolean
  readonly scanner: RefreshStatus['scanner'] | null
  readonly startedAt: number | null
  readonly activity: RefreshActivity | null
  readonly recent: RefreshStatus['recent']
  /** Repositories the last refresh actually attempted, excluding older stored results. */
  readonly checked: ReadonlySet<string>
  readonly reused: ReadonlySet<string>
  /** The running or last completed target. Null means the whole selection. */
  readonly repository: string | null
  readonly building: string | null
  readonly buildErrors: readonly string[]
  readonly finishedAt: number | null
  readonly problem: string | null
  readonly unavailable: readonly string[]
}

interface FindingsController {
  readonly feed: ShallowRef<FindingsFeed | null>
  readonly error: ShallowRef<string | null>
  readonly loading: ShallowRef<boolean>
  readonly refresh: ShallowRef<RefreshState>
  readonly load: () => Promise<void>
  readonly startRefresh: (repository?: string) => Promise<void>
  /** Forgets one repository's findings until its next refresh. */
  readonly reset: (repository: string) => Promise<void>
}

// The refresh runs on the server; the page checks back this often until it finishes.
const POLL_MS = 2000

function activityOf(value: unknown): RefreshActivity {
  const data = fields(value)
  return {
    step: string(data.get('step')),
    ...(data.has('repository') ? { repository: string(data.get('repository')) } : {}),
    ...(data.has('total')
      ? { current: number(data.get('current')), total: number(data.get('total')) }
      : {}),
  }
}

function eventOf(value: unknown): RefreshStatus['recent'][number] {
  return { ...activityOf(value), at: number(fields(value).get('at')) }
}

function refreshStateOf(value: unknown): RefreshState {
  const data = fields(value)
  const scanner = fields(data.get('scanner'))
  const running = data.get('running')
  const active = running === null ? null : fields(running)
  const building = active?.get('building')
  const last = data.get('last')
  const report = last === null || last === undefined ? null : fields(last)
  const repository = (active ?? report)?.get('repository')
  const problem = report?.get('problem')
  const checked = new Set<string>()
  const reused = new Set<string>()
  const buildErrors = array(report?.get('collected') ?? []).flatMap((entry) => {
    const collected = fields(entry)
    const name = string(collected.get('repository'))
    checked.add(name)
    const images = collected.get('images')
    if (images === null) {
      return []
    }
    const inventory = fields(images)
    const computed = fields(inventory.get('computed'))
    if (computed.get('status') === 'unchanged') {
      reused.add(name)
    }
    if (computed.get('status') !== 'failed') {
      return []
    }
    const previous = inventory.get('stale') === true ? ' Findings use the previous inventory.' : ''
    return [string(computed.get('problem')) + previous]
  })
  return {
    scanner: { version: string(scanner.get('version')) },
    activity: optional(active?.get('activity'), activityOf),
    recent: array(data.get('recent')).map((event) => eventOf(event)),
    startedAt: optional((active ?? report)?.get('startedAt'), number),
    checked,
    reused,
    buildErrors,
    finishedAt: report === null ? null : number(report.get('finishedAt')),
    problem: typeof problem === 'string' ? problem : null,
    repository: typeof repository === 'string' ? repository : null,
    running: running !== null,
    building: typeof building === 'string' ? building : null,
    unavailable:
      report === null ? [] : array(report.get('unavailable')).map((name) => string(name)),
  }
}

function message(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback
}

/** The findings feed, loaded while `enabled` is true, and the refresh that renews it. */
export function useFindings(enabled: () => boolean): FindingsController {
  const feed = shallowRef<FindingsFeed | null>(null)
  const failure = shallowRef<string | null>(null)
  const loading = shallowRef(false)
  const refresh = shallowRef<RefreshState>({
    scanner: null,
    startedAt: null,
    activity: null,
    recent: [],
    checked: new Set(),
    reused: new Set(),
    buildErrors: [],
    building: null,
    finishedAt: null,
    problem: null,
    repository: null,
    running: false,
    unavailable: [],
  })
  let timer: ReturnType<typeof setTimeout> | null = null

  async function load(): Promise<void> {
    loading.value = true
    try {
      const loaded = parseFindingsFeed(await apiRequest('/api/findings'))
      rememberBuilds(loaded.repositories)
      feed.value = loaded
      failure.value = null
    } catch (error) {
      failure.value = message(error, 'Could not load the findings.')
    } finally {
      loading.value = false
    }
  }

  async function check(): Promise<void> {
    timer = null
    try {
      const state = refreshStateOf(await apiRequest('/api/refresh'))
      const finished = refresh.value.running && !state.running
      if (finished) {
        // Keep the previous inputs labelled until we can replace them with the new feed.
        refresh.value = {
          ...refresh.value,
          activity: { step: 'Loading updated findings' },
          building: null,
        }
        await load()
      }
      refresh.value = state
      if (state.running) {
        timer = setTimeout(() => void check(), POLL_MS)
      }
    } catch (error) {
      failure.value = message(error, 'Could not read the refresh state.')
    }
  }

  async function startRefresh(repository?: string): Promise<void> {
    if (refresh.value.running) {
      return
    }
    const previous = refresh.value
    refresh.value = {
      ...previous,
      running: true,
      recent: [],
      startedAt: Date.now(),
      repository: repository ?? null,
    }
    failure.value = null
    try {
      refresh.value = refreshStateOf(
        await apiRequest('/api/refresh', { body: { repository }, method: 'POST' }),
      )
      if (refresh.value.running) {
        timer ??= setTimeout(() => void check(), POLL_MS)
      } else {
        await load()
      }
    } catch (error) {
      refresh.value = previous
      failure.value = message(error, 'Could not start a refresh.')
      await check()
    }
  }

  async function reset(repository: string): Promise<void> {
    try {
      await apiRequest('/api/findings', { body: { repository }, method: 'DELETE' })
      await load()
    } catch (error) {
      failure.value = message(error, 'Could not reset the findings.')
    }
  }

  watch(
    enabled,
    () => {
      void load()
      void check()
    },
    { immediate: true },
  )
  onScopeDispose(() => {
    if (timer !== null) {
      clearTimeout(timer)
    }
  })

  return { error: failure, feed, load, loading, refresh, reset, startRefresh }
}
