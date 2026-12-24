<script setup lang="ts" vapor>
import type { RefreshState } from '../../composables/use-findings.ts'
import AppIcon from '../app/AppIcon.vue'

const { names, refresh } = defineProps<{
  readonly names: readonly string[]
  readonly refresh: RefreshState
}>()
const emit = defineEmits<{ scan: [name: string]; remove: [name: string] }>()

function scanning(name: string): boolean {
  return refresh.running && (refresh.repository ?? refresh.activity?.repository) === name
}
</script>

<template>
  <ul class="pending-scans" aria-label="Repositories awaiting their first scan">
    <li v-for="name in names" :key="name">
      <div>
        <strong>{{ name }}</strong>
        <span>{{ scanning(name) ? 'First scan in progress…' : 'First scan pending' }}</span>
      </div>
      <button
        type="button"
        class="button"
        :aria-label="`Scan ${name}`"
        :disabled="refresh.running"
        @click="emit('scan', name)"
      >
        <AppIcon v-if="scanning(name)" name="refresh" class="spinning" />
        Scan
      </button>
      <button
        type="button"
        class="button button-icon"
        :aria-label="`Remove ${name}`"
        :title="`Remove ${name}`"
        @click="emit('remove', name)"
      >
        <AppIcon name="close" />
      </button>
    </li>
  </ul>
</template>
