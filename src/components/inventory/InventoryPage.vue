<script setup lang="ts" vapor>
import { computed, onMounted, ref, watch } from 'vue'

import type { RepositoryInventory } from '../../../server/inventory.ts'
import type { LockfileCoverage as LockfileCoverageData } from '../../../server/lockfile-coverage.ts'
import { isBuildStorageKey } from '../../../shared/import-keys.ts'
import { pages } from '../../composables/engine.ts'
import { useInventory, useInventorySearch } from '../../composables/use-inventory.ts'
import { savedBuild, skippedScript } from '../../utils/build-scans.ts'
import { localProblem } from '../../utils/github-limit.ts'
import { lockfileIssue } from '../../utils/repository-status.ts'
import AppIcon from '../app/AppIcon.vue'
import LockfileCoverage from '../app/LockfileCoverage.vue'
import { repositoryLabel } from '../findings/finding-row.ts'
import ComputedLimits from './ComputedLimits.vue'
import InventorySearch from './InventorySearch.vue'
import InventoryService from './InventoryService.vue'

const { connected, reloadKey = 0 } = defineProps<{
  readonly connected: boolean
  readonly reloadKey?: number
}>()
const { error, load, loading, repositories } = useInventory()
const search = useInventorySearch()
const query = ref('')
const listed = computed(() => repositories.value ?? [])
/** Repositories bomscan has an image inventory of, then those it knows only the lockfiles of. */
const withImages = computed(() => listed.value.filter((entry) => entry.images.state !== 'missing'))
const withoutImages = computed(() =>
  listed.value.filter((entry) => entry.images.state === 'missing'),
)

/** Why a browser build can miss packages. */
function scriptWarning(repository: string): string | null {
  const build = savedBuild(repository)
  return build ? skippedScript(build) : null
}

function submit(): void {
  if (query.value.trim() !== '') {
    void search.search(query.value)
  }
}

function short(commit: string | null): string {
  return commit === null ? 'unknown' : commit.slice(0, 7)
}

/** Lockfiles whose current content was read; unsupported and unreadable ones don't count. */
function readCount(coverage: LockfileCoverageData): number {
  return coverage.lockfiles.filter((lockfile) => lockfile.state === 'read').length
}

// The plain absence the section's intro already explains; image-inventory.ts words it.
const NO_ARTIFACT = /^no \S+ or \S+ artifact on \S+$/iu

/**
 * Why no image inventory was read, without the repository name the row already shows, when it is
 * more than the absence the section's intro explains, such as expired artifacts or missing access.
 */
function unusualReason(entry: RepositoryInventory): string | null {
  const reason = entry.images.error
  if (reason === null) {
    return null
  }
  const prefix = `${entry.repository}: `
  const text = localProblem(reason.startsWith(prefix) ? reason.slice(prefix.length) : reason)
  return NO_ARTIFACT.test(text) ? null : text.charAt(0).toUpperCase() + text.slice(1)
}

/** The lockfiles read, by path, or how many of them were read when some weren't. */
function lockfileList(coverage: LockfileCoverageData): string {
  const read = coverage.lockfiles.filter((lockfile) => lockfile.state === 'read')
  if (!coverage.collected || !coverage.complete || read.length === 0) {
    return lockfileText(coverage)
  }
  const [first, second] = read
  if (read.length > 2) {
    return `${first?.path ?? ''}, ${second?.path ?? ''} and ${read.length - 2} more`
  }
  return read.map((lockfile) => lockfile.path).join(', ')
}

function lockfileText(coverage: LockfileCoverageData): string {
  const issue = lockfileIssue(coverage)
  if (issue !== null) {
    return issue
  }
  if (!coverage.collected) {
    return 'Lockfiles not read yet'
  }
  const total = coverage.lockfiles.length
  return `${readCount(coverage)} of ${total} ${total === 1 ? 'lockfile' : 'lockfiles'} on the branch read`
}

function scanned(time: number | null): string {
  return time === null ? 'never' : new Date(time).toISOString().replace('T', ' ').slice(0, 16)
}

watch(
  () => [connected, reloadKey],
  () => {
    void load()
  },
)
onMounted(() => {
  void load()
})
</script>

<template>
  <section id="inventory" class="section" aria-labelledby="inventory-heading" tabindex="-1">
    <div class="page-heading">
      <div>
        <h1 id="inventory-heading">Inventory</h1>
        <p>What each repository's images ship next to what its lockfiles declare.</p>
      </div>
      <button type="button" class="button" :aria-disabled="loading" @click="loading || load()">
        <AppIcon name="refresh" :class="{ spinning: loading }" />
        {{ loading ? 'Loading…' : 'Reload' }}
      </button>
    </div>

    <InventorySearch
      v-model="query"
      :result="search.result.value"
      :searching="search.searching.value"
      :error="search.error.value"
      @submit="submit"
    />

    <p v-if="error" class="notice error" role="alert">
      <AppIcon name="warning" /><span>{{ error }}</span>
    </p>
    <p v-else-if="repositories === null" role="status" class="inventory-loading">
      Loading inventories…
    </p>
    <div v-else-if="!listed.length && !connected" class="empty-state">
      <h2>No inventories yet</h2>
      <p>Start with a public GitHub repository or an SBOM from your device or registry.</p>
      <div class="page-actions">
        <a class="button button-primary" href="#findings-add">Add repository</a>
        <a class="text-button" href="#settings-imports">Import an SBOM</a>
      </div>
    </div>
    <div v-else-if="!listed.length" class="empty-state">
      <h2>No inventories read yet</h2>
      <p>
        <a href="#findings" class="text-button">Refresh in Findings</a> to read lockfiles and image
        SBOMs.
      </p>
    </div>

    <section
      v-for="entry in withImages"
      :key="entry.repository"
      class="inventory-repository"
      :aria-label="repositoryLabel(entry.repository)"
    >
      <header class="inventory-repository-head">
        <h2>{{ repositoryLabel(entry.repository) }}</h2>
        <ul class="inventory-facts-line">
          <li :data-gap="entry.images.state === 'stale'">
            <AppIcon name="image" />
            <span>
              <template v-if="entry.images.contract === 'imported'">
                {{
                  isBuildStorageKey(entry.repository)
                    ? 'Built in this browser'
                    : 'Imported directly'
                }}
                on {{ scanned(entry.images.scannedAt) }} UTC
              </template>
              <template v-else-if="entry.images.contract === 'bomscan-engine'">
                Computed by bomscan from {{ short(entry.build.commit) }} on
                {{ scanned(entry.images.scannedAt) }} UTC. This scan has no CI attestation.
                <template v-if="entry.images.state === 'stale'">
                  This inventory is stale: the last computation failed.</template
                >
              </template>
              <template v-else>
                Built from {{ short(entry.build.commit) }}, scanned
                {{ scanned(entry.images.scannedAt) }} UTC<template
                  v-if="entry.images.position?.behind"
                  >, {{ entry.images.position.behind }} commits behind
                  {{ entry.images.position.branch }}</template
                >
                <template v-if="entry.images.state === 'stale'">
                  . This inventory is stale: the last read failed.</template
                >
              </template>
            </span>
          </li>
          <li v-if="entry.lockfiles.collected" :data-gap="!entry.lockfiles.complete">
            <AppIcon name="lockfile" /><span>{{
              entry.images.contract === 'imported'
                ? entry.lockfiles.lockfiles.map((file) => file.path).join(', ')
                : lockfileText(entry.lockfiles)
            }}</span>
          </li>
        </ul>
      </header>
      <LockfileCoverage
        v-if="entry.images.contract !== 'imported' && !entry.lockfiles.complete"
        :coverage="entry.lockfiles"
      />
      <p v-if="scriptWarning(entry.repository)" class="notice">
        <AppIcon name="warning" /><span>{{ scriptWarning(entry.repository) }}</span>
      </p>
      <p v-if="entry.images.error" class="notice error">
        <AppIcon name="warning" /><span>{{ entry.images.error }}</span>
      </p>
      <ComputedLimits v-if="entry.images.contract === 'bomscan-engine'" />
      <p v-if="entry.build.problem" class="inventory-note">
        The built commit's lockfiles are unknown. {{ localProblem(entry.build.problem) }}
      </p>
      <div class="services">
        <div class="services-head" aria-hidden="true">
          <span>Service</span>
          <span>Package entries</span>
          <template v-if="entry.images.contract !== 'imported'">
            <span>Not declared</span>
            <span>Declared only</span>
            <span>Drift</span>
          </template>
        </div>
        <InventoryService
          v-for="service in entry.services"
          :key="service.service"
          :service="service"
          :imported="
            entry.images.contract === 'imported' &&
            (isBuildStorageKey(entry.repository) ? 'Browser build' : 'Imported SBOM')
          "
        />
        <p v-if="!entry.services.length" class="inventory-note">
          The image inventory lists no service.
        </p>
      </div>
    </section>

    <section
      v-if="withoutImages.length"
      class="inventory-lockfile-only"
      aria-labelledby="lockfile-only-heading"
    >
      <h2 id="lockfile-only-heading">Lockfiles only</h2>
      <p class="inventory-note">
        These results come from lockfiles alone. To see which packages ship in each image, import an
        <a href="#settings-imports" class="text-button">SBOM</a
        ><template v-if="pages">
          or <a href="#findings-add" class="text-button">build the repository</a></template
        ><template v-else
          >, connect a
          <a href="#settings-github" class="text-button">GitHub Actions workflow</a> that publishes
          SBOMs, or enable
          <a class="text-button" href="#settings-computed">Computed SBOMs</a></template
        >.
      </p>
      <div class="lockfile-only-table">
        <div class="lockfile-only-head" aria-hidden="true">
          <span>Repository</span>
          <span>Lockfiles read</span>
        </div>
        <ul class="lockfile-only-list" aria-label="Repositories known by their lockfiles">
          <li v-for="entry in withoutImages" :key="entry.repository" class="lockfile-only">
            <h3>{{ repositoryLabel(entry.repository) }}</h3>
            <p class="lockfile-only-files" :data-gap="!entry.lockfiles.complete">
              <AppIcon name="lockfile" /><span>{{ lockfileList(entry.lockfiles) }}</span>
            </p>
            <p v-if="unusualReason(entry)" class="lockfile-only-reason">
              <AppIcon name="image" /><span>{{ unusualReason(entry) }}</span>
            </p>
            <LockfileCoverage
              v-if="entry.images.contract !== 'imported' && !entry.lockfiles.complete"
              :coverage="entry.lockfiles"
            />
            <p v-if="entry.build.problem" class="inventory-note">
              The built commit's lockfiles are unknown. {{ localProblem(entry.build.problem) }}
            </p>
          </li>
        </ul>
      </div>
    </section>
  </section>
</template>

<style scoped>
@import '../../styles/media.css';
.inventory-loading {
  color: var(--muted);
}
.inventory-repository {
  display: grid;
  gap: 12px;
  margin-top: 28px;
}
.inventory-repository-head {
  display: grid;
  gap: 6px;
}
.inventory-repository h2,
.lockfile-only h3 {
  overflow-wrap: anywhere;
}
.inventory-facts-line {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 22px;
  margin: 0;
  padding: 0;
  color: var(--muted);
  font-size: var(--text-sm);
  list-style: none;
}
.inventory-facts-line li {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  min-width: 0;
}
.inventory-facts-line svg {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  margin-top: 2px;
}
.inventory-facts-line li[data-gap='true'] svg {
  color: var(--warning);
}
.inventory-note {
  max-width: 90ch;
  margin: 0;
  color: var(--muted);
  font-size: var(--text-sm);
}
.services {
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
}
.services-head {
  display: grid;
  grid-template-columns: minmax(0, 2fr) repeat(4, minmax(0, 1fr)) 16px;
  gap: 16px;
  padding: 9px 16px;
  border-bottom: 1px solid var(--line);
  background: var(--sunken);
  color: var(--muted);
  font-size: var(--text-xs);
  font-weight: 700;
}
.services-head span:not(:first-child) {
  text-align: right;
}
.services > .inventory-note {
  padding: 12px 16px;
}
.inventory-lockfile-only {
  display: grid;
  gap: 10px;
  margin-top: 36px;
}
.lockfile-only-table {
  margin-top: 4px;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
}
.lockfile-only-head {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
  gap: 16px;
  padding: 9px 16px;
  border-bottom: 1px solid var(--line);
  background: var(--sunken);
  color: var(--muted);
  font-size: var(--text-xs);
  font-weight: 700;
}
.lockfile-only-list {
  margin: 0;
  padding: 0;
  list-style: none;
}
.lockfile-only {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
  align-items: center;
  gap: 6px 16px;
  padding: 11px 16px;
}
.lockfile-only + .lockfile-only {
  border-top: 1px solid var(--line);
}
.lockfile-only h3 {
  font-size: var(--text-base);
}
.lockfile-only-files,
.lockfile-only-reason {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  min-width: 0;
  margin: 0;
  color: var(--muted);
  font-size: var(--text-sm);
  overflow-wrap: anywhere;
}
.lockfile-only-files svg,
.lockfile-only-reason svg {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  margin-top: 2px;
}
.lockfile-only-reason svg,
.lockfile-only-files[data-gap='true'] svg {
  color: var(--warning);
}
.lockfile-only > :nth-child(n + 3) {
  grid-column: 2;
}
@media (--phone) {
  .services-head,
  .lockfile-only-head {
    display: none;
  }
  .lockfile-only {
    grid-template-columns: minmax(0, 1fr);
  }
  .lockfile-only > :nth-child(n + 3) {
    grid-column: 1;
  }
}
</style>
