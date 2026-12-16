<script setup lang="ts" vapor>
import type { InventoryPackage } from '../../../server/inventory.ts'
import PackageVersions from './PackageVersions.vue'

const {
  label,
  packages,
  paths = false,
} = defineProps<{
  readonly label: string
  readonly packages: readonly InventoryPackage[]
  /** Whether to show where the SBOM found each package. */
  readonly paths?: boolean
}>()
</script>

<template>
  <div class="table-scroll">
    <table class="inventory-table" :aria-label="label">
      <thead>
        <tr>
          <th scope="col">Package</th>
          <th scope="col">Ecosystem</th>
          <th scope="col">Versions</th>
          <th v-if="paths" scope="col">Found at</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="found in packages" :key="`${found.ecosystem} ${found.name}`">
          <th scope="row">{{ found.name }}</th>
          <td>{{ found.ecosystem }}</td>
          <td><PackageVersions :versions="found.versions" /></td>
          <td v-if="paths" class="inventory-paths">
            <span v-for="path in found.paths" :key="path">{{ path }}</span>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.inventory-paths {
  color: var(--muted);
  font-family: ui-monospace, monospace;
  font-size: var(--text-sm);
}
.inventory-paths span {
  display: block;
  overflow-wrap: anywhere;
}
</style>
