<script setup lang="ts" vapor>
import { computed, useId } from 'vue'

import type { Facet, Facets, Option, Picks } from '../../utils/findings-filters.ts'
import type { Category } from '../../utils/findings-order.ts'
import AppIcon from '../app/AppIcon.vue'
import { severityLabels } from './finding-row.ts'

const {
  facets,
  open,
  panelId,
  search = '',
} = defineProps<{
  readonly facets: Facets
  /** Whether the panel with every filter shows. */
  readonly open: boolean
  readonly panelId: string
  /** The search, shown as an active filter while it narrows the list. */
  readonly search?: string
}>()
const emit = defineEmits<{
  pick: [facet: Facet, value: string | null]
  clear: []
  clearSearch: []
}>()
defineSlots<{
  /** Shown at the top of the panel, such as the view on a narrow screen. */
  readonly lead?: () => unknown
}>()

const ids = useId()
const categoryHints: Readonly<Record<Category, string>> = {
  Declared: 'Listed in a lockfile, but not found in a build or image.',
  Resolved: 'Found in a browser build or a standalone SBOM.',
  Shipped: 'Found in a container image.',
}

interface Filter {
  readonly facet: Facet
  readonly label: string
  readonly all: string
  readonly options: readonly Option<string, number | null>[]
}

const filters = computed((): Filter[] => [
  { all: 'All categories', facet: 'category', label: 'Category', options: facets.categories },
  { all: 'All services', facet: 'service', label: 'Service', options: facets.services },
  {
    all: 'All severities',
    facet: 'severity',
    label: 'Severity',
    options: facets.severities.map((option) => ({
      ...option,
      label: severityLabels[option.value],
    })),
  },
  { all: 'All ecosystems', facet: 'ecosystem', label: 'Ecosystem', options: facets.ecosystems },
  { all: 'All types', facet: 'scope', label: 'Dependency type', options: facets.scopes },
  { all: 'Any fix state', facet: 'fix', label: 'Fix', options: facets.fixes },
])
/** The picks that narrow the list, each with what it reads as. */
const active = computed(() =>
  filters.value.flatMap((filter) => {
    const value = facets.picks[filter.facet]
    const option = filter.options.find((entry) => entry.value === value)
    return value === null
      ? []
      : [{ facet: filter.facet, label: filter.label, value: option?.label ?? value }]
  }),
)

function current(picks: Picks, facet: Facet): string {
  return picks[facet] ?? ''
}

function choose(facet: Facet, event: Event): void {
  const { target } = event
  if (target instanceof HTMLSelectElement) {
    emit('pick', facet, target.value === '' ? null : target.value)
  }
}
</script>

<template>
  <div v-show="open" :id="panelId" class="filters-panel">
    <slot name="lead" />
    <fieldset class="filters-fields">
      <legend class="visually-hidden">Filter findings</legend>
      <div v-for="filter in filters" :key="filter.facet" class="filters-field">
        <div class="filters-label">
          <label :for="`${ids}-${filter.facet}`">{{ filter.label }}</label>
          <template v-if="filter.facet === 'category'">
            <button
              type="button"
              class="filters-help"
              aria-label="What the categories mean"
              title="What the categories mean"
              :popovertarget="`${ids}-hints`"
            >
              <AppIcon name="info" />
            </button>
            <dl :id="`${ids}-hints`" popover class="filters-hints">
              <div v-for="(hint, category) in categoryHints" :key="category">
                <dt>{{ category }}</dt>
                <dd>{{ hint }}</dd>
              </div>
            </dl>
          </template>
        </div>
        <select
          :id="`${ids}-${filter.facet}`"
          class="input"
          :value="current(facets.picks, filter.facet)"
          @change="choose(filter.facet, $event)"
        >
          <option value="">{{ filter.all }}</option>
          <option
            v-for="option in filter.options"
            :key="option.value"
            :value="option.value"
            :disabled="option.count === 0 && !option.picked"
          >
            {{ option.label }} ({{ option.count ?? 'unavailable' }})
          </option>
        </select>
      </div>
    </fieldset>
  </div>
  <div
    v-if="active.length || search"
    class="filters-active"
    aria-label="Active filters"
    role="group"
  >
    <button
      v-if="search"
      type="button"
      class="filter-chip"
      :aria-label="`Remove the search for ${search}`"
      @click="emit('clearSearch')"
    >
      <span class="filter-chip-facet">Search</span>{{ search }}<AppIcon name="close" />
    </button>
    <button
      v-for="filter in active"
      :key="filter.facet"
      type="button"
      class="filter-chip"
      :aria-label="`Remove the filter ${filter.label}: ${filter.value}`"
      @click="emit('pick', filter.facet, null)"
    >
      <span class="filter-chip-facet">{{ filter.label }}</span>{{ filter.value
      }}<AppIcon name="close" />
    </button>
    <button type="button" class="text-button filters-clear" @click="emit('clear')">
      Clear all
    </button>
  </div>
</template>
