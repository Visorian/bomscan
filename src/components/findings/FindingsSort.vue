<script setup lang="ts" vapor>
import { computed } from 'vue'

import { nextSort, sortNames } from '../../utils/findings-sort.ts'
import type { FindingsSort, SortKey } from '../../utils/findings-sort.ts'
import AppIcon from '../app/AppIcon.vue'

const {
  column,
  sort,
  label = null,
} = defineProps<{
  readonly column: SortKey
  readonly sort: FindingsSort | null
  readonly label?: string | null
}>()
const emit = defineEmits<{ sort: [sort: FindingsSort | null] }>()
const direction = computed(() => {
  if (sort?.key !== column) {
    return 'none'
  }
  return sort.desc ? 'descending' : 'ascending'
})
const icons = { none: 'sort', ascending: 'sort-up', descending: 'sort-down' } as const
const actions = {
  none: 'Sort ascending',
  ascending: 'Sorted ascending. Sort descending',
  descending: 'Sorted descending. Restore exposure order',
}
</script>

<template>
  <button
    type="button"
    class="sort-button"
    :data-direction="direction"
    :title="actions[direction]"
    @click="emit('sort', nextSort(sort, column))"
  >
    {{ label ?? sortNames[column] }}
    <AppIcon :name="icons[direction]" />
    <span class="visually-hidden">, {{ actions[direction] }}</span>
  </button>
</template>
