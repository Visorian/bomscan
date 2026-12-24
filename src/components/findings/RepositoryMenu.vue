<script setup lang="ts" vapor>
import { computed, useId, useTemplateRef } from 'vue'

import { isBuildStorageKey, isImportStorageKey } from '../../../shared/import-keys.ts'
import AppIcon from '../app/AppIcon.vue'
import { repositoryLabel } from './finding-row.ts'

const { repository } = defineProps<{
  readonly repository: string
  /** The owner whose whole selection includes this repository. */
  readonly wholeOwner: string | undefined
  /** Whether any refresh runs. */
  readonly busy: boolean
  /** Whether this repository is being refreshed. */
  readonly spinning: boolean
}>()
const emit = defineEmits<{ refresh: []; reset: []; remove: [] }>()
const id = useId()
const menu = useTemplateRef<HTMLElement>('menu')
const label = computed(() => `Actions for ${repositoryLabel(repository)}`)

// Refreshing disables its own button, which would cancel a declarative close.
function close(): void {
  menu.value?.hidePopover()
}
</script>

<template>
  <button
    type="button"
    class="button button-icon repository-more"
    :aria-label="label"
    :title="label"
    :popovertarget="id"
  >
    <AppIcon :name="spinning ? 'refresh' : 'more'" :class="{ spinning }" />
  </button>
  <div :id="id" ref="menu" popover class="repository-menu" role="group" :aria-label="label">
    <button
      type="button"
      :disabled="busy"
      @click="
        close();
        emit('refresh')
      "
    >
      Refresh
    </button>
    <button
      type="button"
      :disabled="busy"
      @click="
        close();
        emit('reset')
      "
    >
      Reset findings
    </button>
    <a v-if="wholeOwner" href="#repositories">Selected with all of {{ wholeOwner }}…</a>
    <button
      v-else
      type="button"
      class="repository-menu-remove"
      :disabled="busy && isBuildStorageKey(repository)"
      @click="
        close();
        emit('remove')
      "
    >
      {{ isImportStorageKey(repository) ? 'Remove import' : 'Remove repository' }}
    </button>
  </div>
</template>
