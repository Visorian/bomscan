<script setup lang="ts" vapor>
import { computed } from 'vue'

import {
  directionNames,
  sortIn,
  sortKeys,
  sortNames,
  startsDescending,
} from '../../utils/findings-sort.ts'
import type { FindingsSort, FindingsView, SortKey } from '../../utils/findings-sort.ts'
import AppIcon from '../app/AppIcon.vue'

const { sort, view } = defineProps<{
  readonly sort: FindingsSort | null
  readonly view: FindingsView
}>()
const emit = defineEmits<{ sort: [sort: FindingsSort | null] }>()

const applied = computed(() => sortIn(view, sort))

function choose(event: Event): void {
  const { target } = event
  if (!(target instanceof HTMLSelectElement)) {
    return
  }
  const key = sortKeys[view].find((candidate) => candidate === target.value)
  emit('sort', key === undefined ? null : { desc: startsDescending[key], key })
}

function flip(key: SortKey, desc: boolean): void {
  emit('sort', { desc: !desc, key })
}
</script>

<template>
  <div class="findings-sort" role="group" aria-label="Sort findings">
    <label class="findings-sort-key"
      ><span>Sort</span
      ><select class="input" :value="applied?.key ?? ''" @change="choose">
        <option value="">Exposure first</option>
        <option v-for="key in sortKeys[view]" :key="key" :value="key">
          {{ sortNames[key] }}
        </option>
      </select></label
    >
    <button
      v-if="applied"
      type="button"
      class="button findings-sort-direction"
      :aria-label="`${directionNames[applied.key][applied.desc ? 'desc' : 'asc']}; reverse the order`"
      @click="flip(applied.key, applied.desc)"
    >
      <AppIcon name="sort" />{{ directionNames[applied.key][applied.desc ? 'desc' : 'asc'] }}
    </button>
  </div>
</template>
