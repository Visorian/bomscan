<script setup lang="ts" vapor>
import { computed } from 'vue'

import { incompleteImages } from '../../../shared/coverage.ts'
import type { FeedRepository } from '../../../shared/findings-model.ts'

const { incomplete, repositories } = defineProps<{
  /** Whether something other than an image's SBOM kept packages from being checked. */
  readonly incomplete: boolean
  /** The repositories the empty result is about. */
  readonly repositories: readonly FeedRepository[]
}>()
const images = computed(() => repositories.flatMap((entry) => entry.images))
const partial = computed(() => incomplete || incompleteImages(images.value).length > 0)
const unknown = computed(() => images.value.some((image) => image.coverage === null))
</script>

<template>
  <div class="empty-state">
    <template v-if="partial">
      <h2>Scan incomplete</h2>
      <p>Some packages could not be checked. Review the scan details and refresh to retry.</p>
    </template>
    <template v-else>
      <h2>No known vulnerability</h2>
      <p>
        The last match found no known vulnerability in what was read. Lockfiles that couldn't be
        read and images without an artifact aren't covered.
        <template v-if="unknown"
          >Some image SBOMs don't say whether they are complete, so packages can be
          missing.</template
        >
      </p>
    </template>
  </div>
</template>
