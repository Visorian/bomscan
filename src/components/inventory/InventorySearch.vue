<script setup lang="ts" vapor>
import { computed, useId } from 'vue'

import type { SearchResult } from '../../../server/inventory-search.ts'
import AppIcon from '../app/AppIcon.vue'
import { repositoryLabel } from '../findings/finding-row.ts'
import PackageVersions from './PackageVersions.vue'

const query = defineModel<string>({ required: true })
const { result, searching, error } = defineProps<{
  readonly result: SearchResult | null
  readonly searching: boolean
  readonly error: string
}>()
const emit = defineEmits<{ submit: [] }>()
const ids = useId()
const summary = computed(() => {
  if (result === null) {
    return ''
  }
  const repositories = new Set(result.hits.map((hit) => hit.repository)).size
  const { name, version } = result.query
  const wanted = version === null ? name : `${name} ${version}`
  if (result.hits.length === 0) {
    return `No repository or imported target has ${wanted}.`
  }
  return `${wanted}: ${result.hits.length} ${result.hits.length === 1 ? 'place' : 'places'} in ${repositories} ${repositories === 1 ? 'repository' : 'repositories'}.`
})
</script>

<template>
  <section class="inventory-search" :aria-labelledby="`${ids}-title`">
    <h2 :id="`${ids}-title`">Find a package</h2>
    <form role="search" class="inventory-search-form" @submit.prevent="emit('submit')">
      <label class="inventory-search-field">
        <span class="visually-hidden">Package name, optionally with a version or range</span>
        <AppIcon name="search" />
        <input
          v-model="query"
          class="input"
          type="search"
          autocomplete="off"
          spellcheck="false"
          placeholder="lodash or lodash@4.17.21"
          :aria-describedby="`${ids}-help`"
        />
      </label>
      <button class="button button-primary" type="submit" :aria-disabled="searching">
        {{ searching ? 'Searching…' : 'Search' }}
      </button>
    </form>
    <p :id="`${ids}-help`" class="inventory-search-help">
      An exact version works for every ecosystem. Ranges such as <code>^1.2</code>,
      <code>~1.2.3</code> or <code>&gt;=1.2 &lt;2</code>, joined with <code>||</code>, work for npm,
      Go, crates.io and Node.js.
    </p>
    <p v-if="error" role="alert" class="error inventory-search-help">{{ error }}</p>
    <template v-else-if="result">
      <p role="status" class="inventory-search-summary">{{ summary }}</p>
      <p v-for="skip in result.skipped" :key="skip.ecosystem" class="inventory-search-help">
        Left out of the range in {{ skip.ecosystem }}: {{ skip.reason }}.
      </p>
      <div v-if="result.hits.length" class="table-scroll">
        <table class="inventory-table" :aria-label="`Search results for ${summary}`">
          <thead>
            <tr>
              <th scope="col">Repository</th>
              <th scope="col">Where</th>
              <th scope="col">Package</th>
              <th scope="col">Versions</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="hit in result.hits"
              :key="`${hit.repository} ${hit.kind} ${hit.path} ${hit.ecosystem} ${hit.name}`"
            >
              <th scope="row">{{ repositoryLabel(hit.repository) }}</th>
              <td>{{ hit.kind === 'image' ? 'Image' : 'Lockfile' }} <code>{{ hit.path }}</code></td>
              <td>
                {{ hit.name }} <span class="inventory-search-ecosystem">{{ hit.ecosystem }}</span>
              </td>
              <td><PackageVersions :versions="hit.versions" /></td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </section>
</template>

<style scoped>
@import '../../styles/media.css';
.inventory-search {
  display: grid;
  gap: 10px;
  padding: 18px 20px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
}
.inventory-search-form {
  display: flex;
  gap: 8px;
  max-width: 720px;
}
.inventory-search-field {
  position: relative;
  flex: 1;
  min-width: 0;
}
.inventory-search-field svg {
  position: absolute;
  top: 50%;
  left: 11px;
  width: 17px;
  height: 17px;
  color: var(--faint);
  transform: translateY(-50%);
  pointer-events: none;
}
.inventory-search-field .input {
  height: 40px;
  padding-left: 36px;
}
.inventory-search-form .button {
  height: 40px;
}
.inventory-search-help,
.inventory-search-summary {
  max-width: 80ch;
  margin: 0;
  color: var(--muted);
  font-size: var(--text-sm);
}
.inventory-search-summary {
  color: var(--text);
  font-weight: 700;
}
.inventory-search-help.error {
  color: var(--danger);
}
.inventory-search-ecosystem {
  margin-left: 6px;
  color: var(--muted);
  font-size: var(--text-xs);
}
@media (pointer: coarse) {
  .inventory-search-field .input,
  .inventory-search-form .button {
    height: 44px;
  }
}
@media (--phone) {
  .inventory-search {
    padding: 14px;
  }
}
</style>
