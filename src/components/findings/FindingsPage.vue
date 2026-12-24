<script setup lang="ts" vapor>
import { computed, shallowRef, useId, watch } from 'vue'

import { incompleteImages } from '../../../shared/coverage.ts'
import type { BuildRequest } from '../../../shared/findings-model.ts'
import {
  importTargetName,
  isBuildStorageKey,
  isImportStorageKey,
} from '../../../shared/import-keys.ts'
import { canBuild, chooseMode, pages } from '../../composables/engine.ts'
import { useBuild } from '../../composables/use-build.ts'
import { useFindings } from '../../composables/use-findings.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import { groupFindings, groupKey } from '../../utils/finding-groups.ts'
import { investigationPrompt } from '../../utils/finding-prompt.ts'
import {
  findingCounts,
  findingFacets,
  noPicks,
  pendingRepositories,
  searchFindings,
} from '../../utils/findings-filters.ts'
import type { Facet, Picks } from '../../utils/findings-filters.ts'
import { orderFindings, plural } from '../../utils/findings-order.ts'
import { sortIn, sortPhrase } from '../../utils/findings-sort.ts'
import type { FindingsSort as Sort, FindingsView } from '../../utils/findings-sort.ts'
import {
  isRateLimit,
  localProblem,
  onlyRateLimited,
  repositoryLimits,
  retryTime,
} from '../../utils/github-limit.ts'
import { lockfileIssue } from '../../utils/repository-status.ts'
import AppIcon from '../app/AppIcon.vue'
import LockfileCoverage from '../app/LockfileCoverage.vue'
import CopyPrompt from './CopyPrompt.vue'
import { findingRows, repositoryLabel } from './finding-row.ts'
import type { FindingRow } from './finding-row.ts'
import FindingDetail from './FindingDetail.vue'
import FindingGroups from './FindingGroups.vue'
import FindingsFilters from './FindingsFilters.vue'
import FindingsSort from './FindingsSort.vue'
import FindingsSummary from './FindingsSummary.vue'
import FindingsTable from './FindingsTable.vue'
import NoFindings from './NoFindings.vue'
import PendingScans from './PendingScans.vue'
import RepositoryInput from './RepositoryInput.vue'
import RepositoryList from './RepositoryList.vue'
import ScanStatus from './ScanStatus.vue'

const {
  connected,
  picker,
  publicAuthenticated,
  inMenu,
  reloadKey = 0,
} = defineProps<{
  readonly connected: boolean
  /** Whether a GitHub connection lists repositories to pick from. */
  readonly picker: boolean
  readonly publicAuthenticated: boolean
  readonly inMenu: boolean
  readonly reloadKey?: number
}>()
const emit = defineEmits<{ picked: []; scanned: [] }>()
const { error, feed, load, loading, refresh, reset, startRefresh } = useFindings(() => connected)
watch(
  () => refresh.value.running,
  (running) => {
    if (!running) {
      emit('scanned')
    }
  },
)
const { errors, imports, removeRepository } = useSettingsSession()
const builds = useBuild()
const busy = computed(() => refresh.value.running || builds.running.value)
const removeError = shallowRef('')
const picks = shallowRef<Picks>(noPicks)
const opened = shallowRef<FindingRow | null>(null)
const search = shallowRef('')
const filtersOpen = shallowRef(false)
/** Grouped by package version or one row per advisory. */
const view = shallowRef<FindingsView>('groups')
/** One sort for both views; a key the view lacks leaves it in the page's order. */
const sort = shallowRef<Sort | null>(null)
const applied = computed(() => sortIn(view.value, sort.value))
const ids = useId()

watch(
  () => reloadKey,
  () => {
    void load()
  },
)

const repositories = computed(() => feed.value?.repositories ?? [])
const pending = computed(() => (feed.value ? pendingRepositories(feed.value) : []))
// The refresh follows Settings even before a new selection has any findings to display.
const targets = computed(() => {
  const selection = feed.value?.selection
  if (!selection) {
    return []
  }
  const names = new Set([...selection.repositories, ...(selection.publicRepositories ?? [])])
  return [
    ...selection.owners.map((owner) => `all repositories under ${owner}`),
    ...[...names].filter((name) => !selection.owners.includes(name.slice(0, name.indexOf('/')))),
    ...repositories.value
      .filter((entry) => entry.contract === 'imported')
      .map((entry) => repositoryLabel(entry.repository)),
  ]
})
const visibleTargets = 2
function targetList(items: readonly string[]): string {
  const names = items.slice(0, visibleTargets)
  if (items.length > visibleTargets) {
    names.push(`${items.length - visibleTargets} more`)
  }
  return new Intl.ListFormat('en').format(names)
}
const targetSummary = computed(() => targetList(targets.value))
const refreshTarget = computed(() =>
  refresh.value.repository === null ? null : repositoryLabel(refresh.value.repository),
)
const ordered = computed(() => orderFindings(feed.value?.findings ?? [], repositories.value))
const searched = computed(() => searchFindings(ordered.value, search.value.trim()))
const facets = computed(() => findingFacets(searched.value, repositories.value, picks.value))
const rows = computed(() => findingRows(facets.value.findings, repositories.value))
const versions = computed(() => new Set(facets.value.findings.map(groupKey)).size)
const counts = computed(() => findingCounts(ordered.value, repositories.value))
/** What the summary counts: everything the search and the picks allow, whatever the severity. */
const scoped = computed(() => {
  const inScope = findingFacets(searched.value, repositories.value, {
    ...facets.value.picks,
    severity: null,
  }).findings
  const groups = groupFindings(
    inScope.filter((finding) => finding.ignored === null),
    repositories.value,
  )
  return {
    counts: findingCounts(inScope, repositories.value),
    fixes: {
      advisories: groups.reduce((total, group) => total + group.fix.fixes, 0),
      versions: groups.filter(
        (group) => group.fix.upgrade !== null && group.fix.fixes === group.fix.total,
      ).length,
    },
    versions: groups.length,
  }
})
const checkedCount = computed(
  () => repositories.value.filter((entry) => entry.matchedAt !== null).length,
)
const selectedRepository = computed(() =>
  repositories.value.find((entry) => entry.repository === facets.value.picks.repository),
)
const hasResults = computed(() =>
  selectedRepository.value ? selectedRepository.value.matchedAt !== null : checkedCount.value > 0,
)
const scopeLabel = computed(() =>
  facets.value.picks.repository === null
    ? `across ${plural(checkedCount.value, 'repository', 'repositories')}`
    : `in ${repositoryLabel(facets.value.picks.repository)}`,
)
const picked = computed(
  () => Object.values(facets.value.picks).filter((value) => value !== null).length,
)
const prompt = computed(() =>
  investigationPrompt(
    facets.value.findings,
    repositories.value,
    facets.value.picks,
    search.value.trim(),
  ),
)
const unmatchedIgnores = computed(() =>
  repositories.value.flatMap((entry) =>
    entry.ignores
      .filter((ignore) => !ignore.matched)
      .map((ignore) => ({
        advisory: ignore.advisory,
        reason: ignore.reason,
        repository: entry.repository,
      })),
  ),
)
// A single GitHub refusal can appear in the refresh, build and lockfile reports.
const rateLimits = computed(() => repositoryLimits(repositories.value, refresh.value.checked))
const limitedNames = computed(() => targetList([...rateLimits.value.current.keys()]))
const limits = computed(() => [
  ...new Set(
    [
      refresh.value.problem,
      ...refresh.value.buildErrors,
      error.value,
      ...[...rateLimits.value.current.values()].flat(),
    ].filter((problem): problem is string => isRateLimit(problem)),
  ),
])
const retry = computed(() => retryTime(limits.value))
const buildErrors = computed(() =>
  refresh.value.buildErrors.filter((problem) => !isRateLimit(problem)),
)
const failedRefresh = computed(
  () =>
    refresh.value.problem !== null ||
    refresh.value.unavailable.length > 0 ||
    buildErrors.value.length > 0 ||
    repositories.value.some(
      (entry) =>
        refresh.value.checked.has(entry.repository) &&
        (entry.matchError !== null || entry.lockfiles.problem !== null),
    ),
)
const failedReads = computed(() =>
  repositories.value.filter(
    (entry) =>
      (selectedRepository.value === undefined || selectedRepository.value === entry) &&
      entry.contract !== 'imported' &&
      entry.lockfiles.problem !== null &&
      !isRateLimit(entry.lockfiles.problem),
  ),
)
const incompleteImports = computed(() =>
  repositories.value.filter(
    (entry) =>
      entry.contract === 'imported' &&
      entry.imageError &&
      (!selectedRepository.value || selectedRepository.value === entry),
  ),
)
const shownRepositories = computed(() =>
  selectedRepository.value ? [selectedRepository.value] : repositories.value,
)
const incompleteInventories = computed(() =>
  shownRepositories.value
    .map((entry) => ({ images: incompleteImages(entry.images), repository: entry.repository }))
    .filter((entry) => entry.images.length > 0),
)
const incomplete = computed(() =>
  repositories.value.filter(
    (entry) =>
      entry.contract !== 'imported' &&
      !entry.lockfiles.complete &&
      !onlyRateLimited(entry) &&
      entry.lockfiles.problem === null,
  ),
)
// The coverage notice already explains why a repository with no stored results has no matches.
const matchErrors = computed(() =>
  repositories.value.filter(
    (entry) =>
      entry.matchError !== null ||
      (entry.matchedAt === null &&
        !isRateLimit(entry.imageError) &&
        !onlyRateLimited(entry) &&
        (entry.lockfiles.collected || entry.imageState !== 'none')),
  ),
)

function pick(facet: Facet, value: string | null): void {
  picks.value = { ...facets.value.picks, [facet]: value }
}

function leaveMenu(): void {
  if (inMenu) {
    emit('picked')
    document.querySelector<HTMLElement>('#findings')?.focus({ preventScroll: true })
    scrollTo({ behavior: 'instant', top: 0 })
  }
}

async function resetRepository(key: string): Promise<void> {
  await reset(key)
  emit('scanned')
}

/** Saving the change reloads the feed through `reloadKey`. */
async function remove(key: string): Promise<void> {
  removeError.value = ''
  if (isImportStorageKey(key) || isBuildStorageKey(key)) {
    const removed = await imports.removeTarget(isBuildStorageKey(key) ? key : importTargetName(key))
    removeError.value = removed ? '' : imports.error.value
  } else {
    await removeRepository(key)
    removeError.value = errors.remove
  }
}

/** Repeats the scan each repository was added with, all of them without a target. */
async function refreshOne(target?: string): Promise<void> {
  if (busy.value) {
    return
  }
  const saved = repositories.value.flatMap((entry) =>
    entry.build && (target === undefined || entry.repository === target) ? [entry.build] : [],
  )
  if (saved.length > 0) {
    const { cancelled, rebuilt } = await builds.refresh(saved)
    if (rebuilt > 0) {
      await load()
      emit('scanned')
    }
    // A new build was just matched. Without one, the saved packages still are.
    if (cancelled || (target !== undefined && rebuilt > 0)) {
      return
    }
  }
  await startRefresh(target)
}

async function buildSource(source: BuildRequest | File): Promise<void> {
  const key = await builds.start(source)
  if (key === null) {
    return
  }
  await load()
  clear()
  pick('repository', key)
  emit('scanned')
}

function clear(): void {
  picks.value = noPicks
  search.value = ''
}

function time(value: number): string {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/** The last refresh, by its time alone when it was today. */
function refreshed(value: number): string {
  const at = new Date(value)
  const today = at.toDateString() === new Date().toDateString()
  return at.toLocaleString(
    undefined,
    today ? { timeStyle: 'short' } : { dateStyle: 'medium', timeStyle: 'short' },
  )
}
</script>

<template>
  <section id="findings" class="section" aria-labelledby="findings-heading" tabindex="-1">
    <div class="page-heading findings-heading">
      <div>
        <h1 id="findings-heading">Findings</h1>
        <details v-if="targets.length" class="refresh-targets">
          <summary>Refresh all checks {{ targetSummary }}</summary>
          <ul v-if="targets.length > visibleTargets">
            <li v-for="name in targets" :key="name">{{ name }}</li>
          </ul>
          <div>
            <template v-if="pages"
              >Repeats each scan in its saved mode. Builds run again only when their branch has new
              commits.
            </template>
            <template v-else
              >Refresh all checks GitHub lockfiles and looks for published SBOMs through connected
              GitHub accounts. Public access skips Actions artifacts. Enabled Dockerfile builds can
              generate SBOMs from source. Imports are rechecked without downloading them again. </template
            >Filters only change the results you see.
          </div>
        </details>
        <p v-else>Known vulnerabilities in the dependencies your repositories declare and ship.</p>
      </div>
      <div v-if="targets.length" class="page-actions">
        <span role="status" class="page-actions-state">
          <template v-if="refresh.running && refreshTarget"
            >Refreshing {{ refreshTarget }}…</template
          >
          <template v-else-if="!refresh.running && refresh.finishedAt !== null">
            {{
              limits.length || failedRefresh
                ? 'Last attempt'
                : refreshTarget
                  ? `Refreshed ${refreshTarget}`
                  : 'Refreshed all'
            }}
            at
            <time
              :datetime="new Date(refresh.finishedAt).toISOString()"
              :title="time(refresh.finishedAt)"
              >{{ refreshed(refresh.finishedAt) }}</time
            >
          </template>
        </span>
        <button type="button" class="button" :aria-disabled="busy" @click="refreshOne()">
          <AppIcon name="refresh" :class="{ spinning: refresh.running && !refreshTarget }" />
          {{ refresh.running && !refreshTarget ? 'Refreshing all…' : 'Refresh all' }}
        </button>
      </div>
    </div>
    <RepositoryInput
      :build="builds"
      :busy="busy"
      :connected="picker"
      @scan="refreshOne($event)"
      @build="buildSource"
    />
    <ScanStatus
      v-if="refresh.scanner"
      :refresh="refresh"
      :repositories="repositories"
      :previous-limits="rateLimits.previous"
      :public-repositories="feed?.selection.publicRepositories ?? []"
      @retry="refreshOne($event)"
    />
    <div class="findings-notices">
      <div v-if="limits.length && !refresh.running" class="notice" role="alert">
        <AppIcon name="warning" />
        <div>
          <strong
            >GitHub rate limit reached{{ limitedNames ? ` for ${limitedNames}` : '' }}.</strong
          >
          Results may be incomplete or out of date.
          <template v-if="!publicAuthenticated && feed?.selection.publicRepositories?.length"
            ><a href="#settings-github">{{
              pages ? 'Add a PAT' : 'Sign in to GitHub or add a PAT'
            }}</a>
            for a higher limit.
          </template>
          <template v-if="retry">Retry after {{ retry }}.</template>
          <template v-else>Refresh to retry.</template>
          <details class="rate-details">
            <summary>Failed requests</summary>
            <p v-for="problem in limits" :key="problem">{{ localProblem(problem) }}</p>
          </details>
        </div>
      </div>
      <p
        v-if="connected && refresh.problem && !isRateLimit(refresh.problem) && !refresh.running"
        class="notice error"
        role="alert"
      >
        <AppIcon name="warning" /><span>{{
          pages ? refresh.problem : `The last refresh couldn't read GitHub: ${refresh.problem}`
        }}</span>
      </p>
      <p v-if="refresh.unavailable.length && !refresh.running" class="notice">
        <AppIcon name="warning" /><span
          >The connection can't read {{ refresh.unavailable.join(', ') }}.</span
        >
      </p>
      <template v-if="!refresh.running">
        <p v-for="problem in buildErrors" :key="problem" class="notice error" role="alert">
          <AppIcon name="warning" /><span>{{ problem }}</span>
        </p>
      </template>
      <p v-if="removeError" class="notice error" role="alert">
        <AppIcon name="warning" /><span>{{ removeError }}</span>
      </p>
      <p v-if="error && !isRateLimit(error)" class="notice error" role="alert">
        <AppIcon name="warning" /><span>{{ error }}</span>
      </p>
    </div>
    <p v-if="!error && feed === null && loading" class="findings-loading" role="status">
      Loading findings…
    </p>
    <PendingScans
      v-if="pending.length"
      :class="{ 'pending-inline': repositories.length }"
      :names="pending"
      :refresh="refresh"
      @scan="refreshOne($event)"
      @remove="remove"
    />
    <div v-else-if="feed && targets.length === 0 && !busy" class="empty-state">
      <h2>Nothing scanned yet</h2>
      <p>Enter a public GitHub repository above. No sign-in needed.</p>
    </div>
    <div v-else-if="feed && repositories.length === 0 && !busy" class="empty-state">
      <h2>No results yet</h2>
      <p>Choose Refresh all to scan the selected repositories.</p>
    </div>
    <template v-if="feed && repositories.length > 0">
      <div
        v-if="
          matchErrors.length ||
          incomplete.length ||
          failedReads.length ||
          incompleteImports.length ||
          incompleteInventories.length
        "
        class="findings-notices"
      >
        <div v-for="entry in failedReads" :key="entry.repository" class="notice" role="status">
          <AppIcon name="warning" />
          <div>
            <strong>{{ entry.repository }}</strong>
            <p>{{ localProblem(entry.lockfiles.problem ?? '') }}</p>
            <p v-if="entry.matchedAt && entry.lockfiles.collected">
              Showing results from {{ time(entry.matchedAt) }}.
            </p>
            <template v-if="entry.lockfiles.failure === 'unsupported'">
              <a href="#settings-imports">Import an SBOM</a>
              <template v-if="pages && canBuild">
                or
                <a href="#findings-add" @click="chooseMode(true)">build the repository</a></template
              >
            </template>
            <a
              v-else-if="
                feed?.selection.owners.some((owner) => entry.repository.startsWith(`${owner}/`))
              "
              href="#repositories"
              >Change the selection</a
            >
            <button v-else type="button" class="text-button" @click="remove(entry.repository)">
              Remove repository
            </button>
          </div>
        </div>
        <p v-for="entry in incompleteImports" :key="entry.repository" class="notice" role="status">
          <AppIcon name="warning" />
          <span>{{ repositoryLabel(entry.repository) }}: {{ entry.imageError }}</span>
        </p>
        <p
          v-for="entry in incompleteInventories"
          :key="entry.repository"
          class="notice"
          role="status"
        >
          <AppIcon name="warning" />
          <span
            >{{ repositoryLabel(entry.repository) }}: the image inventory is incomplete for
            {{ entry.images.join(', ') }}. Some findings may be missing.</span
          >
        </p>
        <p
          v-for="entry in matchErrors"
          :key="entry.repository"
          class="notice"
          :class="{ error: entry.matchError }"
        >
          <AppIcon name="warning" /><span
            >{{ repositoryLabel(entry.repository) }}:
            {{
              pages && entry.matchError
                ? entry.matchError
                : entry.matchedAt === null
                  ? `not matched against OSV yet${entry.matchError ? `: ${entry.matchError}` : '.'}`
                  : `the last match failed, these findings are from ${time(entry.matchedAt)}: ${entry.matchError}`
            }}</span
          >
        </p>
        <details v-if="incomplete.length" class="notice findings-coverage">
          <summary>
            <AppIcon name="warning" /><span
              >Lockfile coverage is incomplete for
              {{ plural(incomplete.length, 'repository', 'repositories') }}. Some findings may be
              missing.</span
            >
            <AppIcon name="chevron" />
          </summary>
          <LockfileCoverage
            v-for="entry in incomplete"
            :key="entry.repository"
            :coverage="entry.lockfiles"
            :repository="entry.repository"
          />
        </details>
      </div>
      <FindingsSummary
        v-if="hasResults"
        :counts="scoped.counts"
        :picked="facets.picks.severity"
        :scope="scopeLabel"
        :versions="scoped.versions"
        :fixes="scoped.fixes"
        @severity="pick('severity', $event)"
      />
      <div class="findings-layout">
        <Teleport defer to="#menu-repositories" :disabled="!inMenu">
          <aside class="findings-rail">
            <div class="findings-rail-top">
              <h2 class="findings-rail-heading">Repositories</h2>
              <a
                v-if="!inMenu"
                class="button button-icon"
                href="#findings-add"
                aria-label="Add repository"
                title="Add repository"
                ><AppIcon name="add"
              /></a>
            </div>
            <PendingScans
              v-if="pending.length"
              :names="pending"
              :refresh="refresh"
              @scan="
                refreshOne($event);
                leaveMenu()
              "
              @remove="remove"
            />
            <RepositoryList
              :counts="counts"
              :picked="facets.picks.repository"
              :owners="feed.selection.owners"
              :repositories="repositories"
              :refreshing="busy"
              :refresh-target="refresh.repository ?? refresh.activity?.repository ?? null"
              @refresh="
                refreshOne($event);
                leaveMenu()
              "
              @reset="resetRepository"
              @remove="remove"
              @repository="
                pick('repository', $event);
                leaveMenu()
              "
            />
          </aside>
        </Teleport>
        <div class="findings-main">
          <div class="findings-toolbar">
            <label class="findings-search"
              ><AppIcon name="search" /><span class="visually-hidden">Search findings</span
              ><input
                v-model="search"
                class="input"
                type="search"
                autocomplete="off"
                spellcheck="false"
                placeholder="Package, advisory or CVE"
            /></label>
            <button
              type="button"
              class="button findings-filters-toggle"
              :aria-expanded="filtersOpen"
              :aria-controls="`${ids}-filters`"
              @click="filtersOpen = !filtersOpen"
            >
              <AppIcon name="filter" />Filters<span v-if="picked" class="findings-filters-count"
                ><span class="visually-hidden">, </span>{{ picked
                }}<span class="visually-hidden"> active</span></span
              >
            </button>
            <div class="segmented findings-view" role="group" aria-label="Show findings">
              <button type="button" :aria-pressed="view === 'groups'" @click="view = 'groups'">
                By package
              </button>
              <button
                type="button"
                :aria-pressed="view === 'advisories'"
                @click="view = 'advisories'"
              >
                By advisory
              </button>
            </div>
          </div>
          <FindingsFilters
            :facets="facets"
            :open="filtersOpen"
            :panel-id="`${ids}-filters`"
            :search="search.trim()"
            @pick="pick"
            @clear="clear"
            @clear-search="search = ''"
          >
            <template #lead>
              <div class="segmented filters-view" role="group" aria-label="Show findings">
                <button type="button" :aria-pressed="view === 'groups'" @click="view = 'groups'">
                  By package
                </button>
                <button
                  type="button"
                  :aria-pressed="view === 'advisories'"
                  @click="view = 'advisories'"
                >
                  By advisory
                </button>
              </div>
              <FindingsSort class="filters-sort" :sort="sort" :view="view" @sort="sort = $event" />
            </template>
            <template #trail>
              <div class="filters-repositories">
                <div class="findings-rail-top">
                  <h3>Repositories</h3>
                  <a
                    class="button button-icon"
                    href="#findings-add"
                    aria-label="Add repository"
                    title="Add repository"
                    ><AppIcon name="add"
                  /></a>
                </div>
                <PendingScans
                  v-if="pending.length"
                  :names="pending"
                  :refresh="refresh"
                  @scan="refreshOne($event)"
                  @remove="remove"
                />
                <RepositoryList
                  :counts="counts"
                  :picked="facets.picks.repository"
                  :owners="feed.selection.owners"
                  :repositories="repositories"
                  :refreshing="busy"
                  :refresh-target="refresh.repository ?? refresh.activity?.repository ?? null"
                  @refresh="refreshOne($event)"
                  @reset="resetRepository"
                  @remove="remove"
                  @repository="pick('repository', $event)"
                />
              </div>
            </template>
          </FindingsFilters>
          <div v-if="hasResults" class="findings-selection">
            <p role="status">
              <template v-if="view === 'groups'"
                >{{ versions }}<span class="findings-selection-long"> package</span>
                {{ versions === 1 ? 'version' : 'versions' }},
                {{ plural(rows.length, 'advisory', 'advisories') }}</template
              ><template v-else>{{ plural(rows.length, 'advisory', 'advisories') }}</template
              ><template v-if="rows.length !== ordered.length"> of {{ ordered.length }}</template
              ><span v-if="applied" class="findings-selection-sort"
                >, {{ sortPhrase(applied) }}</span
              >
            </p>
            <FindingsSort
              v-if="rows.length"
              class="selection-sort"
              :sort="sort"
              :view="view"
              @sort="sort = $event"
            />
            <CopyPrompt
              v-if="rows.length"
              label="Copy prompt for these"
              :description="`Copy the investigation prompt for the ${plural(rows.length, 'finding')} shown`"
              :text="prompt"
            />
          </div>
          <template v-if="rows.length">
            <FindingGroups
              v-if="view === 'groups'"
              :rows="rows"
              :repositories="repositories"
              :sort="applied"
              @open="opened = $event"
            />
            <FindingsTable
              v-else
              :rows="rows"
              :sort="applied"
              @open="opened = $event"
              @sort="sort = $event"
            />
          </template>
          <div v-else-if="!hasResults" class="empty-state findings-empty">
            <h2>
              {{
                selectedRepository
                  ? (lockfileIssue(selectedRepository.lockfiles) ?? 'Scan incomplete')
                  : 'No scan results available'
              }}
            </h2>
            <p v-if="selectedRepository">
              Vulnerability status is unknown for
              {{ repositoryLabel(selectedRepository.repository) }}.
            </p>
            <p v-else>None of the selected repositories could be checked for vulnerabilities.</p>
            <button
              v-if="selectedRepository"
              type="button"
              class="button"
              :disabled="busy"
              @click="refreshOne(selectedRepository.repository)"
            >
              Retry scan
            </button>
            <button
              v-if="facets.picks.repository"
              type="button"
              class="text-button"
              @click="pick('repository', null)"
            >
              All repositories
            </button>
          </div>
          <div v-else-if="ordered.length" class="empty-state findings-empty">
            <h2>No finding matches</h2>
            <p>
              Nothing in {{ plural(ordered.length, 'finding') }} matches the search and filters.
            </p>
            <button type="button" class="button" @click="clear">Clear search and filters</button>
          </div>
          <NoFindings
            v-else
            class="findings-empty"
            :incomplete="
              matchErrors.length > 0 ||
              incomplete.length > 0 ||
              limits.length > 0 ||
              failedReads.length > 0
            "
            :repositories="shownRepositories"
          />
          <section
            v-if="unmatchedIgnores.length"
            class="findings-ignores"
            aria-labelledby="ignores-heading"
          >
            <h2 id="ignores-heading">CI ignores that match nothing</h2>
            <p>
              These <code>bun audit --ignore</code> advisories match no current finding. The
              advisory may have been withdrawn or the package updated.
            </p>
            <ul>
              <li
                v-for="ignore in unmatchedIgnores"
                :key="`${ignore.repository} ${ignore.advisory}`"
              >
                {{ ignore.repository }}: <code>{{ ignore.advisory }}</code
                ><template v-if="ignore.reason">, {{ ignore.reason }}</template>
              </li>
            </ul>
          </section>
        </div>
      </div>
      <FindingDetail
        :row="opened"
        :findings="ordered"
        :repositories="repositories"
        @close="opened = null"
      />
    </template>
  </section>
</template>
