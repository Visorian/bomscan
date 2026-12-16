<script setup lang="ts" vapor>
import type { VersionAdvisories } from '../../../server/inventory.ts'

const { versions } = defineProps<{ readonly versions: readonly VersionAdvisories[] }>()
const shown = 2

function advisoryUrl(id: string): string {
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
}
</script>

<template>
  <span v-if="!versions.length" class="versions-none">none</span>
  <ul v-else class="versions">
    <li v-for="entry in versions" :key="entry.version">
      <code>{{ entry.version }}</code>
      <span v-if="entry.advisories.length" class="versions-advisories">
        <a
          v-for="id in entry.advisories.slice(0, shown)"
          :key="id"
          :href="advisoryUrl(id)"
          target="_blank"
          rel="noopener noreferrer"
          >{{ id }}</a
        ><span v-if="entry.advisories.length > shown">
          and {{ entry.advisories.length - shown }} more</span
        >
      </span>
    </li>
  </ul>
</template>

<style scoped>
.versions {
  display: grid;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}
.versions li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 2px 8px;
}
code {
  font-family: ui-monospace, monospace;
  font-size: var(--text-sm);
  overflow-wrap: anywhere;
}
.versions-advisories {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 2px 6px;
  color: var(--danger);
  font-size: var(--text-sm);
}
.versions-advisories a {
  text-decoration: underline;
  text-underline-offset: 3px;
}
.versions-none {
  color: var(--faint);
  font-size: var(--text-sm);
}
</style>
