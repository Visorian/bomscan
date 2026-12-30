<script setup lang="ts" vapor>
import { computed, ref, useId, watch } from 'vue'

import { incompleteImages } from '../../../shared/coverage.ts'
import type { FeedRepository } from '../../../shared/findings-model.ts'
import { importTargetName } from '../../../shared/import-keys.ts'
import { pages } from '../../composables/engine.ts'
import type { BuildState } from '../../composables/use-build.ts'
import type { RefreshState } from '../../composables/use-findings.ts'
import { downloadSbom } from '../../composables/use-imports.ts'
import { artifactLabels, buildOutcome, skippedScript } from '../../utils/build-scans.ts'
import { plural } from '../../utils/findings-order.ts'
import { isRateLimit, localProblem } from '../../utils/github-limit.ts'
import { repositoryIssue } from '../../utils/repository-status.ts'
import AppIcon from '../app/AppIcon.vue'
import BuildProgress from './BuildProgress.vue'
import { repositoryLabel, SHORT_SHA } from './finding-row.ts'

const { build, refresh, repositories, publicRepositories } = defineProps<{
  readonly build: BuildState
  readonly refresh: RefreshState
  readonly repositories: readonly FeedRepository[]
  readonly publicRepositories: readonly string[]
  readonly previousLimits: ReadonlyMap<string, readonly string[]>
}>()
const emit = defineEmits<{ retry: [repository: string] }>()
const downloadError = ref('')
async function download(repository: string): Promise<void> {
  downloadError.value = ''
  try {
    await downloadSbom(repository, `${importTargetName(repository)}.cdx.json`)
  } catch (error) {
    downloadError.value = error instanceof Error ? error.message : 'Could not download the SBOM.'
  }
}
const expanded = ref(false)
const detailsId = useId()
const progress = computed(() => {
  if (build.running.value) {
    return build.status.value
  }
  const { activity, building } = refresh
  const name = activity?.repository ? repositoryLabel(activity.repository) : ''
  return [activity?.step, building, name].filter(Boolean).join(' · ') || 'Updating findings…'
})
const now = ref(Date.now())
const second = 1000
const minute = 60
watch(
  () => refresh.running,
  (running, _, cleanup) => {
    if (running) {
      now.value = Date.now()
      const timer = setInterval(() => {
        now.value = Date.now()
      }, second)
      cleanup(() => clearInterval(timer))
    }
  },
  { immediate: true },
)

const elapsed = computed(() => {
  const end = refresh.running ? now.value : refresh.finishedAt
  if (refresh.startedAt === null || end === null) {
    return null
  }
  const seconds = Math.max(0, Math.floor((end - refresh.startedAt) / second))
  return seconds < minute ? `${seconds}s` : `${Math.floor(seconds / minute)}m ${seconds % minute}s`
})

const imports = { local: 'Local import', oci: 'OCI import', mixed: 'Local and OCI import' }
const sources = new Map([
  ['attestation', 'Attestation'],
  ['syft', 'Syft'],
  ['oci', 'OCI artifact'],
  ['file', 'File'],
  ['engine', 'bomscan-engine'],
])

function imageSource(entry: FeedRepository): string {
  switch (entry.contract) {
    case 'bomscan-sboms.json': {
      return 'GitHub Actions artifact'
    }
    case 'bomscan-engine': {
      return 'Built from Dockerfiles'
    }
    case 'imported': {
      if (entry.build) {
        return `${buildOutcome(entry.build)} of ${entry.build.sha.slice(0, SHORT_SHA)}`
      }
      return entry.importKind === null ? 'Imported SBOM' : imports[entry.importKind]
    }
    case null: {
      return 'No image SBOM'
    }
  }
}

function producers(entry: FeedRepository): string {
  return [...new Set(entry.images.map(({ source }) => sources.get(source) ?? source))].join(', ')
}

function readLocks(entry: FeedRepository): string[] {
  return entry.lockfiles.lockfiles
    .filter((lock) => lock.state === 'read' || lock.kept)
    .map((lock) => lock.path)
}

// These are the inputs behind the displayed results, even while a refresh is still running.
const inputs = computed(() => {
  const contracts = new Set(repositories.map((entry) => entry.contract))
  const names: string[] = []
  if (repositories.some((entry) => readLocks(entry).length > 0)) {
    names.push('GitHub lockfiles')
  }
  if (contracts.has('bomscan-sboms.json')) {
    names.push('GitHub Actions SBOMs')
  }
  if (contracts.has('bomscan-engine')) {
    names.push('Dockerfile SBOMs')
  }
  if (repositories.some((entry) => entry.build)) {
    names.push('browser builds')
  }
  if (repositories.some((entry) => entry.contract === 'imported' && !entry.build)) {
    names.push('imported SBOMs')
  }
  const images = repositories.some((entry) => entry.contract !== null)
  const list = new Intl.ListFormat('en').format(names)
  const label = images ? list.charAt(0).toUpperCase() + list.slice(1) : 'GitHub lockfiles only'
  return { images, label: names.length > 0 ? label : null }
})
const matched = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const eventTime = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' })
</script>

<template>
  <div class="scan-status">
    <button
      class="scan-overview"
      type="button"
      :aria-expanded="expanded"
      :aria-controls="detailsId"
      @click="expanded = !expanded"
    >
      <span class="scan-engine"
        ><AppIcon name="engine" />
        <strong>{{ pages ? 'Browser' : 'Server' }}</strong>
        <span v-if="!pages">OSV-Scanner {{ refresh.scanner?.version }}</span>
      </span>
      <span v-if="refresh.running || build.running.value" class="scan-inputs scan-live">
        <AppIcon name="refresh" class="spinning" />
        <span role="status" :title="progress">{{ progress }}</span>
        <span v-if="build.running.value" class="scan-duration">
          <progress
            v-if="!expanded"
            aria-label="Build progress"
            max="100"
            :value="build.progress.value"
          />
          {{ Math.round(build.progress.value) }}%
        </span>
        <span v-else class="scan-duration">
          <span v-if="refresh.activity?.total && refresh.activity.total > 1">
            {{ refresh.activity.current }} of {{ refresh.activity.total }}
          </span>
          {{ elapsed }}
        </span>
      </span>
      <span v-else class="scan-inputs">
        <AppIcon :name="inputs.images ? 'image' : 'lockfile'" />
        <span :title="inputs.label ?? undefined">
          {{ inputs.label ?? 'No scan inputs yet' }}
          <span v-if="previousLimits.size" class="scan-warning">{{
            ` · ${plural(previousLimits.size, 'earlier failure')}`
          }}</span>
        </span>
      </span>
      <span class="scan-toggle"
        >{{ build.results.value.length ? 'Build results' : 'Scan details' }}
        <AppIcon name="chevron"
      /></span>
    </button>
    <BuildProgress
      v-if="build.running.value || build.status.value || build.errors.value.length"
      :expanded="expanded"
      :build="build"
    />
    <div v-if="expanded" :id="detailsId" class="scan-details">
      <details v-if="refresh.recent.length" class="scan-activity" :open="refresh.running">
        <summary>Recent activity</summary>
        <ol>
          <li v-for="(event, index) in refresh.recent" :key="index">
            <time :datetime="new Date(event.at).toISOString()">{{
              eventTime.format(event.at)
            }}</time>
            <span
              ><strong v-if="event.repository">{{ repositoryLabel(event.repository) }}</strong
              >{{ ` ${event.step}` }}</span
            >
          </li>
        </ol>
      </details>
      <p v-if="downloadError" role="alert" class="error">{{ downloadError }}</p>
      <p v-if="pages">
        Files stay on this device. Only package names and versions go to OSV.
        <a class="text-button" href="./pilot/licenses/NOTICE.md">Software notices</a>
      </p>
      <div class="scan-caption">
        <strong>{{
          refresh.running && repositories.length ? 'Previous scan inputs' : 'Scan inputs'
        }}</strong>
        <span v-if="!refresh.running && elapsed">Last refresh took {{ elapsed }}</span>
      </div>
      <p v-if="!repositories.length">
        Refresh a repository to see its lockfiles and image SBOM sources here.
      </p>
      <div v-for="entry in repositories" :key="entry.repository" class="scan-entry">
        <div>
          <strong>{{ repositoryLabel(entry.repository) }}</strong>
          <span v-if="entry.matchError" class="scan-warning">{{
            pages ? 'Scan incomplete' : 'OSV match failed'
          }}</span>
          <span v-else-if="entry.matchedAt">Checked {{ matched.format(entry.matchedAt) }}</span>
          <span v-else class="scan-warning">{{ repositoryIssue(entry) ?? 'Not yet matched' }}</span>
          <button
            v-if="pages && (entry.build || (entry.contract === null && entry.lockfiles.collected))"
            type="button"
            class="text-button"
            @click="download(entry.repository)"
          >
            Download SBOM
          </button>
          <details v-if="previousLimits.has(entry.repository)" class="rate-details">
            <summary class="scan-warning">GitHub rate limit on an earlier refresh</summary>
            <p v-for="problem in previousLimits.get(entry.repository)" :key="problem">
              {{ localProblem(problem) }}
            </p>
            <button
              type="button"
              class="text-button"
              :disabled="refresh.running"
              @click="emit('retry', entry.repository)"
            >
              Retry {{ repositoryLabel(entry.repository) }}
            </button>
          </details>
        </div>
        <div v-if="entry.contract !== 'imported'">
          <b v-if="readLocks(entry).length">{{
            plural(readLocks(entry).length, 'GitHub lockfile')
          }}</b>
          <span>{{ readLocks(entry).join(', ') }}</span>
          <span v-if="entry.lockfiles.peerProblem">{{
            localProblem(entry.lockfiles.peerProblem)
          }}</span>
          <span v-if="!entry.lockfiles.complete" class="scan-warning">{{
            isRateLimit(entry.lockfiles.problem)
              ? 'Incomplete coverage'
              : (entry.lockfiles.problem ?? 'Incomplete coverage')
          }}</span>
        </div>
        <div v-else-if="entry.build">Rebuilt on refresh when its branch has new commits</div>
        <div v-else>Stored snapshot, rechecked without downloading</div>
        <div>
          <b
            >{{ imageSource(entry)
            }}<template v-if="entry.artifactId !== null"> #{{ entry.artifactId }}</template></b
          >
          <span v-if="entry.contract === 'bomscan-sboms.json'">{{ entry.contract }}</span>
          <span
            v-if="
              entry.contract === null &&
              publicRepositories.includes(entry.repository) &&
              !entry.imageError
            "
            >Public access skips GitHub Actions</span
          >
          <template v-if="entry.build">
            <span v-for="image in entry.images" :key="image.service"
              >{{ image.artifact ? artifactLabels[image.artifact] : image.service }} ·
              {{ plural(image.components, 'component') }}</span
            >
            <span v-for="path in readLocks(entry)" :key="path"
              >{{ artifactLabels.lockfile }} · {{ path }}</span
            >
            <span v-if="skippedScript(entry.build)" class="scan-warning">{{
              skippedScript(entry.build)
            }}</span>
          </template>
          <span v-else-if="entry.images.length"
            >{{ plural(entry.images.length, 'image') }} · {{ producers(entry) }}</span
          >
          <span v-if="incompleteImages(entry.images).length" class="scan-warning"
            >Incomplete SBOM: {{ incompleteImages(entry.images).join(', ') }}</span
          >
          <span v-if="entry.imageState === 'stale'" class="scan-warning"
            >Using the previous SBOM</span
          >
          <span v-else-if="refresh.reused.has(entry.repository)">Reused unchanged SBOMs</span>
          <span
            v-if="
              entry.imageError &&
              !isRateLimit(entry.imageError) &&
              entry.imageError !== entry.lockfiles.problem
            "
            class="scan-warning"
            >{{ entry.imageError }}</span
          >
        </div>
      </div>
    </div>
  </div>
</template>
