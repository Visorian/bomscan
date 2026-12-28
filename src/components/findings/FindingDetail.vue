<script setup lang="ts" vapor>
import { computed, onMounted, onScopeDispose, useTemplateRef, watch } from 'vue'

import { compareVersions } from '../../../packages/matching/src/fixed-versions.ts'
import type { FeedFinding, FeedRepository } from '../../../shared/findings-model.ts'
import { findingPrompt } from '../../utils/finding-prompt.ts'
import { dependencyLabel } from '../../utils/findings-filters.ts'
import { evidenceLabels, evidenceOf, imageEvidence, plural } from '../../utils/findings-order.ts'
import { pseudoCommit } from '../../utils/releases.ts'
import AppIcon from '../app/AppIcon.vue'
import CopyPrompt from './CopyPrompt.vue'
import {
  branchName,
  repositoryLabel,
  severityLabels,
  SHORT_SHA,
  wrapSegments,
} from './finding-row.ts'
import type { FindingRow } from './finding-row.ts'
import FindingRemediation from './FindingRemediation.vue'

const { row, findings, repositories } = defineProps<{
  readonly row: FindingRow | null
  /** Every finding, to name the other places the same package version occurs. */
  readonly findings: readonly FeedFinding[]
  readonly repositories: readonly FeedRepository[]
}>()
const emit = defineEmits<{ close: [] }>()
const dialog = useTemplateRef<HTMLDialogElement>('dialog')
/** Marks the history entry the open sheet adds, so going back closes the sheet. */
const SHEET_ENTRY = 'findingDetail'

/** Whether the current history entry is the one the open sheet added. */
function onSheetEntry(): boolean {
  const state: unknown = history.state
  return typeof state === 'object' && state !== null && SHEET_ENTRY in state
}

watch(
  () => row,
  (next) => {
    const element = dialog.value
    if (next !== null && element !== null && !element.open) {
      element.showModal()
      // Back, a phone's swipe included, then closes the sheet instead of leaving the page behind
      // a modal dialog that no longer shows but still blocks every click.
      history.pushState({ [SHEET_ENTRY]: true }, '')
    }
  },
  { flush: 'post' },
)

/** Drops the sheet's history entry when the sheet closes any other way than going back. */
function onClose(): void {
  if (onSheetEntry()) {
    history.back()
  }
  emit('close')
}

const listeners = new AbortController()
onMounted(() => {
  addEventListener(
    'popstate',
    () => {
      if (dialog.value?.open === true) {
        dialog.value.close()
      } else if (onSheetEntry()) {
        // Forward onto the entry of a sheet that has since closed: nothing to show, so skip it.
        history.back()
      }
    },
    { signal: listeners.signal },
  )
})
onScopeDispose(() => {
  listeners.abort()
})

const finding = computed(() => row?.finding ?? null)
const repository = computed(() => row?.repository)
const images = computed(() => {
  const shipped = new Set(
    finding.value?.locations.filter((place) => place.kind === 'image').map((place) => place.path),
  )
  return (repository.value?.images ?? []).filter((image) => shipped.has(image.service))
})
const lockfiles = computed(
  () => finding.value?.locations.filter((place) => place.kind === 'lockfile') ?? [],
)
const fixed = computed(
  () =>
    finding.value?.fixed.toSorted((left, right) =>
      compareVersions(left, right, finding.value?.ecosystem),
    ) ?? [],
)
const position = computed(() => repository.value?.position ?? null)
const branch = computed(() => branchName(repository.value))
/** The same package version elsewhere: other advisories here, and other repositories. */
const elsewhere = computed(() => {
  const current = finding.value
  if (current === null) {
    return []
  }
  const same = findings.filter(
    (entry) =>
      entry.ecosystem === current.ecosystem &&
      entry.name === current.name &&
      entry.version === current.version &&
      entry.repository !== current.repository,
  )
  const byRepository = new Map<string, Set<string>>()
  for (const entry of same) {
    const places = byRepository.get(entry.repository) ?? new Set<string>()
    for (const place of entry.locations) {
      places.add(place.path)
    }
    byRepository.set(entry.repository, places)
  }
  return [...byRepository].map(([name, places]) => ({ places: [...places], repository: name }))
})
/** For a version the branch dropped, what bomscan's match says of each version installed now. */
const replacements = computed(() => {
  const current = finding.value
  if (current?.branch?.state !== 'fixed') {
    return []
  }
  return current.branch.versions.map((version) => ({
    advisories: findings.filter(
      (entry) =>
        entry.repository === current.repository &&
        entry.ecosystem === current.ecosystem &&
        entry.name === current.name &&
        entry.version === version,
    ).length,
    version,
  }))
})
const prompt = computed(() =>
  finding.value === null ? '' : findingPrompt(finding.value, repositories),
)

/** Closes the sheet on a click on its backdrop, which reports the dialog as its target. */
function closeOutside(event: MouseEvent): void {
  const element = dialog.value
  const box = element?.getBoundingClientRect()
  if (element === null || box === undefined) {
    return
  }
  const inside =
    event.clientX >= box.left &&
    event.clientX <= box.right &&
    event.clientY >= box.top &&
    event.clientY <= box.bottom
  if (!inside) {
    element.close()
  }
}

function date(value: number): string {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}
</script>

<template>
  <dialog
    ref="dialog"
    class="finding-detail"
    aria-labelledby="finding-detail-heading"
    @close="onClose"
    @click.self="closeOutside"
  >
    <template v-if="row && finding">
      <header class="finding-detail-head">
        <div>
          <h2 id="finding-detail-heading">
            <template v-for="(part, index) in wrapSegments(finding.name)" :key="index"
              ><wbr v-if="index > 0" />{{ part }}</template
            >&#32;<span class="finding-version">{{ finding.version }}</span>
          </h2>
          <p class="finding-detail-meta">
            <span class="severity-tag" :data-severity="finding.severity">{{
              severityLabels[finding.severity]
            }}</span>
            <span>{{ finding.ecosystem || 'Unknown ecosystem' }}</span>
            <span>{{ repositoryLabel(finding.repository) }}</span>
          </p>
        </div>
        <form method="dialog">
          <button type="submit" class="button button-icon" aria-label="Close the finding">
            <AppIcon name="close" />
          </button>
        </form>
      </header>
      <div class="finding-detail-body">
        <p v-if="finding.summary" class="finding-summary">{{ finding.summary }}</p>
        <FindingRemediation :finding="finding" />
        <dl class="finding-facts">
          <div>
            <dt>Advisory</dt>
            <dd>
              <a :href="finding.url" target="_blank" rel="noopener noreferrer">{{
                finding.advisory
              }}</a>
              <template v-if="finding.ids.length > 1">
                (also {{ finding.ids.slice(1).join(', ') }})</template
              >
              <span v-if="finding.cves.length" class="finding-sub">{{
                finding.cves.join(', ')
              }}</span>
            </dd>
          </div>
          <div>
            <dt>Fixed in</dt>
            <dd>
              <template v-if="row.fixedIn.state === 'available'">
                {{ row.fixedIn.version
                }}<span v-if="fixed.length > 1" class="finding-sub"
                  >Fixed versions: {{ fixed.join(', ') }}</span
                >
              </template>
              <template v-else-if="row.fixedIn.state === 'unreleased'">
                <code class="finding-version">{{ row.fixedIn.version }}</code>
                <span class="finding-sub"
                  >Not a release yet: this is
                  {{
                    pseudoCommit(row.fixedIn.version) === null
                      ? 'a pre-release'
                      : `a Go pseudo-version for commit ${pseudoCommit(row.fixedIn.version)}`
                  }}, and no released version is listed as fixing it.</span
                >
              </template>
              <template v-else-if="row.fixedIn.state === 'unknown'">
                Unknown. {{ row.fixedIn.reason }}
              </template>
              <template v-else-if="fixed.length">{{ row.fixedIn.reason }}</template>
              <template v-else>No fixed version is published.</template>
            </dd>
          </div>
          <div>
            <dt>Evidence</dt>
            <dd>
              <b>{{ evidenceLabels[evidenceOf(row.exposure.tier)] }}</b>
              <ul class="finding-places">
                <li v-for="image in images" :key="image.service">
                  <template v-if="imageEvidence(repository, image.service)">{{
                    image.computed ? 'Computed image of' : 'Image of'
                  }}</template>
                  <template v-else>Inventory from</template>&#32;<b>{{ image.service }}</b
                  >&#32;<code>{{ image.reference }}</code>
                </li>
                <li v-for="place in lockfiles" :key="place.path">
                  <code>{{ place.path }}</code>,
                  {{ dependencyLabel(place) }}
                </li>
              </ul>
              <span class="finding-sub">{{ row.exposure.note }}</span>
            </dd>
          </div>
          <div>
            <dt>Scanned build</dt>
            <dd>
              <template v-if="position">
                <a
                  v-if="position.runUrl !== null"
                  :href="position.runUrl"
                  target="_blank"
                  rel="noopener noreferrer"
                  ><code>{{ position.sha.slice(0, SHORT_SHA) }}</code></a
                ><code v-else>{{ position.sha.slice(0, SHORT_SHA) }}</code
                ><template v-if="position.committedAt !== null">
                  from {{ date(position.committedAt) }}</template
                >.
                <template v-if="position.behind === null"
                  >How far {{ position.branch }} moved since is unknown.</template
                >
                <template v-else-if="position.behind === 0"
                  >{{ position.branch }} has no newer commits.</template
                >
                <template v-else
                  >{{ position.branch }} is {{ plural(position.behind, 'commit') }} ahead.</template
                >
                <template v-if="position.newer === null">
                  Whether a newer build exists is unknown.</template
                >
                <template v-else-if="position.newer !== 'none'">
                  Build
                  <a :href="position.newer.runUrl" target="_blank" rel="noopener noreferrer"
                    ><code>{{ position.newer.sha.slice(0, SHORT_SHA) }}</code></a
                  >
                  is newer and not scanned yet.</template
                >
              </template>
              <template v-else-if="repository?.build"
                >Scanned in the browser from
                <code>{{ repository.build.sha.slice(0, SHORT_SHA) }}</code>.</template
              >
              <template v-else-if="repository?.contract === 'imported'"
                >Imported directly{{
                  repository.scannedAt === null ? '' : ` on ${date(repository.scannedAt)}`
                }}; no GitHub build is linked.</template
              >
              <template v-else-if="repository?.contract === 'bomscan-engine'"
                >bomscan computed the images itself at the branch head
                {{ repository.scannedAt === null ? '' : `on ${date(repository.scannedAt)}` }}; no CI
                build published them.</template
              >
              <template v-else-if="repository?.imageState === 'none'"
                >No image artifact was read for this repository.</template
              >
              <template v-else>The image artifact names no build.</template>
              <span v-if="repository?.imageState === 'stale'" class="finding-sub error"
                >The last read failed: {{ repository.imageError }}</span
              >
            </dd>
          </div>
          <div>
            <dt>Since the build</dt>
            <dd>
              <template v-if="repository?.contract === 'imported'"
                >No branch lockfiles are tracked.</template
              >
              <template v-else-if="finding.branch === null"
                >Found in {{ branch }}'s own lockfile, so it is still installed there.</template
              >
              <template v-else-if="finding.branch.state === 'fixed'">
                {{ branch }} dropped this version from {{ finding.branch.paths.join(', ') }}.
                <template v-for="entry in replacements" :key="entry.version">
                  It installs {{ entry.version }} now, for which the last match lists
                  {{ plural(entry.advisories, 'advisory', 'advisories') }}.
                </template>
                <template v-if="replacements.length === 0"
                  >It installs no version of it now.</template
                >
                <span class="finding-sub"
                  >The next scanned build ships that; until then the image still has this
                  version.</span
                >
              </template>
              <template v-else-if="finding.branch.state === 'installed'"
                >{{ branch }} still installs it in {{ finding.branch.paths.join(', ') }}.</template
              >
              <template v-else>Unknown: {{ finding.branch.reason }}</template>
            </dd>
          </div>
          <div v-if="finding.ignored">
            <dt>CI ignore</dt>
            <dd>
              <code>bun audit --ignore {{ finding.ignored.advisory }}</code>
              <span v-if="finding.ignored.reason" class="finding-sub">{{
                finding.ignored.reason
              }}</span>
            </dd>
          </div>
          <div v-if="finding.purl">
            <dt>Package URL</dt>
            <dd>
              <code class="finding-purl">{{ finding.purl }}</code>
            </dd>
          </div>
          <div v-if="elsewhere.length">
            <dt>Same version elsewhere</dt>
            <dd>
              <b>{{ evidenceLabels[evidenceOf(row.exposure.tier)] }}</b>
              <ul class="finding-places">
                <li v-for="entry in elsewhere" :key="entry.repository">
                  {{ repositoryLabel(entry.repository) }}: {{ entry.places.join(', ') }}
                </li>
              </ul>
            </dd>
          </div>
        </dl>
        <div class="finding-prompt">
          <CopyPrompt
            label="Copy prompt"
            :description="`Copy the investigation prompt for ${finding.advisory} in ${finding.name} ${finding.version}`"
            :text="prompt"
          />
          <details>
            <summary>Show the prompt</summary>
            <pre>{{ prompt }}</pre>
          </details>
        </div>
      </div>
    </template>
  </dialog>
</template>
