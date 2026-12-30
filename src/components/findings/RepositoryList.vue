<script setup lang="ts" vapor>
import { computed } from 'vue'

import { incompleteImages } from '../../../shared/coverage.ts'
import type { FeedRepository } from '../../../shared/findings-model.ts'
import { isImportStorageKey } from '../../../shared/import-keys.ts'
import { buildOutcome, skippedScript } from '../../utils/build-scans.ts'
import type { FindingCounts } from '../../utils/findings-filters.ts'
import { plural, severities } from '../../utils/findings-order.ts'
import { repositoryIssue } from '../../utils/repository-status.ts'
import AppIcon from '../app/AppIcon.vue'
import { repositoryDisplayName, SHORT_SHA } from './finding-row.ts'
import RepositoryMenu from './RepositoryMenu.vue'

const { counts, owners, picked, repositories } = defineProps<{
  /** Open findings of every repository, whatever else is picked. */
  readonly counts: FindingCounts
  readonly picked: string | null
  /** Owners selected as a whole, whose repositories can't be removed one by one. */
  readonly owners: readonly string[]
  readonly repositories: readonly FeedRepository[]
  readonly refreshing: boolean
  readonly refreshTarget: string | null
}>()
const emit = defineEmits<{
  repository: [name: string | null]
  refresh: [name: string]
  reset: [name: string]
  remove: [name: string]
}>()

const byName = computed(() => new Map(repositories.map((entry) => [entry.repository, entry])))
const most = computed(() => Math.max(1, ...counts.repositories.map((entry) => entry.total ?? 0)))
const anyResults = computed(() => counts.repositories.some((entry) => entry.total !== null))

/** The source, freshness and known gaps of the repository's image findings. */
function images(entry: FeedRepository | undefined): { text: string; gap: boolean } | null {
  if (entry?.build) {
    const { request, sha, workspace } = entry.build
    const parts = [
      buildOutcome(entry.build),
      sha.slice(0, SHORT_SHA),
      sha.startsWith(request.ref) ? '' : request.ref,
      workspace === '.' ? 'Repository root' : (workspace ?? request.directory),
      request.entry,
    ]
    const skipped = skippedScript(entry.build) !== null
    if (skipped) {
      parts.push('build script skipped')
    }
    return { gap: skipped || entry.imageError !== null, text: parts.filter(Boolean).join(' · ') }
  }
  if (entry === undefined || entry.imageState === 'none') {
    return null
  }
  const source = imageSource(entry)
  const partial = incompleteImages(entry.images).length
  return partial === 0
    ? source
    : { gap: true, text: `${source.text}, ${plural(partial, 'incomplete SBOM')}` }
}

function imageSource(entry: FeedRepository): { text: string; gap: boolean } {
  if (entry.contract === 'imported') {
    return { gap: false, text: `Imported, ${plural(entry.images.length, 'image')}` }
  }
  if (entry.contract === 'bomscan-engine') {
    return entry.imageState === 'stale'
      ? { gap: true, text: 'Previous Dockerfile SBOMs, last scan failed' }
      : { gap: false, text: 'Dockerfile SBOMs without CI attestation' }
  }
  const { position } = entry
  if (position === null) {
    return entry.imageState === 'stale'
      ? { gap: true, text: 'Previous GitHub Actions SBOMs, last read failed' }
      : { gap: false, text: 'GitHub Actions SBOMs, build unknown' }
  }
  const parts = [`GitHub Actions build ${position.sha.slice(0, SHORT_SHA)}`]
  if (position.behind === 0) {
    parts.push(`head of ${position.branch}`)
  } else if (position.behind !== null) {
    parts.push(`${plural(position.behind, 'commit')} behind ${position.branch}`)
  }
  if (position.newer !== null && position.newer !== 'none') {
    parts.push(`newer build ${position.newer.sha.slice(0, SHORT_SHA)} not scanned`)
  }
  if (entry.imageState === 'stale') {
    parts.push('last read failed')
  }
  const newer = position.newer !== null && position.newer !== 'none'
  return { gap: entry.imageState === 'stale' || newer, text: parts.join(', ') }
}

function lockfiles(entry: FeedRepository | undefined): { text: string; gap: boolean } | null {
  if (entry === undefined || entry.contract === 'imported') {
    return null
  }
  const { lockfiles: coverage } = entry
  const issue = repositoryIssue(entry)
  if (issue !== null) {
    return { gap: true, text: issue }
  }
  if (!coverage.collected) {
    return { gap: true, text: 'Lockfiles not read' }
  }
  if (coverage.complete) {
    if (entry.imageState !== 'none') {
      return null
    }
    return coverage.lockfiles.length > 0
      ? { gap: false, text: 'GitHub lockfiles only' }
      : { gap: true, text: 'No lockfiles or image SBOMs' }
  }
  const read = coverage.lockfiles.filter((lockfile) => lockfile.state === 'read').length
  return { gap: true, text: `${read} of ${plural(coverage.lockfiles.length, 'lockfile')} read` }
}

function owner(name: string): string {
  const display = repositoryDisplayName(name)
  const slash = display.indexOf('/')
  return slash === -1 ? '' : display.slice(0, slash + 1)
}

function short(name: string): string {
  const display = repositoryDisplayName(name)
  return display.slice(display.indexOf('/') + 1)
}
</script>

<template>
  <nav class="repositories" aria-label="Repositories">
    <ul>
      <li>
        <button
          type="button"
          class="repository"
          :aria-pressed="picked === null"
          @click="emit('repository', null)"
        >
          <span class="repository-name"><b>All repositories</b></span>
          <span class="repository-total">{{ anyResults ? counts.total : '—' }}</span>
        </button>
      </li>
      <li v-for="entry in counts.repositories" :key="entry.repository">
        <button
          type="button"
          class="repository"
          :aria-pressed="picked === entry.repository"
          @click="emit('repository', picked === entry.repository ? null : entry.repository)"
        >
          <span class="repository-name"
            ><span class="repository-owner">{{ owner(entry.repository) }}</span
            ><b>{{ short(entry.repository) }}</b
            ><template v-if="isImportStorageKey(entry.repository)"> (imported)</template></span
          >
          <span class="repository-total">{{ entry.total ?? '—' }}</span>
          <span v-if="entry.total !== null" class="repository-bar" aria-hidden="true"
            ><span
              v-for="level in severities"
              :key="level"
              :data-severity="level"
              :style="{ width: `${(entry.severities[level] / most) * 100}%` }"
          /></span>
          <span
            v-if="lockfiles(byName.get(entry.repository)) || images(byName.get(entry.repository))"
            class="repository-facts"
          >
            <span
              v-if="lockfiles(byName.get(entry.repository))"
              class="repository-fact"
              :data-gap="lockfiles(byName.get(entry.repository))?.gap"
              ><AppIcon :name="entry.total === null ? 'warning' : 'lockfile'" />{{
                lockfiles(byName.get(entry.repository))?.text
              }}</span
            >
            <span
              v-if="images(byName.get(entry.repository))"
              class="repository-fact"
              :data-gap="images(byName.get(entry.repository))?.gap"
              :title="byName.get(entry.repository)?.build ? 'Built in this browser' : undefined"
              ><AppIcon :name="byName.get(entry.repository)?.build ? 'engine' : 'image'" />{{
                images(byName.get(entry.repository))?.text
              }}</span
            >
          </span>
        </button>
        <RepositoryMenu
          :repository="entry.repository"
          :whole-owner="owners.find((name) => entry.repository.startsWith(`${name}/`))"
          :busy="refreshing"
          :spinning="refreshing && refreshTarget === entry.repository"
          @refresh="emit('refresh', entry.repository)"
          @reset="emit('reset', entry.repository)"
          @remove="emit('remove', entry.repository)"
        />
      </li>
    </ul>
  </nav>
</template>
