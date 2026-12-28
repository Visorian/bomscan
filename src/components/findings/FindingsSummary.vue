<script setup lang="ts" vapor>
import { computed } from 'vue'

import type { Severity } from '../../../packages/matching/src/osv-findings.ts'
import type { FindingCounts } from '../../utils/findings-filters.ts'
import { plural, severities } from '../../utils/findings-order.ts'
import { severityLabels } from './finding-row.ts'

const { counts, fixes, picked, scope, versions } = defineProps<{
  /** Open findings in the current scope: every pick but the severity. */
  readonly counts: FindingCounts
  readonly picked: Severity | null
  /** Where the counts come from, such as "across 5 repositories". */
  readonly scope: string
  /** Package versions the open findings fall in. */
  readonly versions: number
  /** Open advisories a released upgrade fixes, and package versions one upgrade fixes entirely. */
  readonly fixes: { readonly advisories: number; readonly versions: number }
}>()
const emit = defineEmits<{ severity: [level: Severity | null] }>()

const segments = computed(() =>
  severities
    .filter((level) => counts.severities[level] > 0)
    .map((level) => ({
      level,
      share: counts.total === 0 ? 0 : (counts.severities[level] / counts.total) * 100,
    })),
)

function toggle(level: Severity): void {
  if (counts.severities[level] === 0 && picked !== level) {
    return
  }
  emit('severity', picked === level ? null : level)
}
</script>

<template>
  <section class="summary" aria-labelledby="summary-heading">
    <div class="summary-top">
      <h2 id="summary-heading" class="summary-headline">
        <span class="summary-total">{{ counts.total }}</span>
        <span class="summary-words"
          >open {{ counts.total === 1 ? 'finding' : 'findings' }}
          <span class="summary-scope" :title="scope"
            >in {{ plural(versions, 'package version') }} {{ scope }}</span
          ></span
        >
      </h2>
      <dl class="summary-fixes" :aria-hidden="!counts.total">
        <div>
          <dt>Have a released fix</dt>
          <dd><b>{{ fixes.advisories }}</b> of {{ counts.total }}</dd>
        </div>
        <div>
          <dt>One upgrade fixes all</dt>
          <dd><b>{{ fixes.versions }}</b> of {{ plural(versions, 'version') }}</dd>
        </div>
      </dl>
    </div>
    <div class="summary-bar" :data-picked="picked !== null" aria-hidden="true">
      <span
        v-for="segment in segments"
        :key="segment.level"
        class="summary-segment"
        :data-severity="segment.level"
        :data-active="picked === segment.level"
        :style="{ flexGrow: segment.share }"
        @click="toggle(segment.level)"
      />
      <span v-if="!segments.length" class="summary-segment summary-segment-empty" />
    </div>
    <ul class="summary-legend" aria-label="Filter by severity">
      <li v-for="level in severities" :key="level">
        <button
          type="button"
          class="summary-level"
          :data-severity="level"
          :aria-pressed="picked === level"
          :aria-disabled="counts.severities[level] === 0 && picked !== level"
          :aria-label="`${counts.severities[level]} ${severityLabels[level].toLowerCase()}: ${picked === level ? 'show every severity' : 'show only these'}`"
          @click="toggle(level)"
        >
          <span class="summary-count">{{ counts.severities[level] }}</span>
          <span class="summary-label">{{ severityLabels[level] }}</span>
        </button>
      </li>
      <li v-if="counts.ignored" class="summary-ignored">
        <span class="summary-count">{{ counts.ignored }}</span>
        <span class="summary-label">ignored in CI</span>
      </li>
    </ul>
  </section>
</template>
