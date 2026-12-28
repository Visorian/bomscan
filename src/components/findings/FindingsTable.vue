<script setup lang="ts" vapor>
import {
  createSortedRowModel,
  rowSortingFeature,
  tableFeatures,
  useTable,
} from '@tanstack/vue-table'
import type { Row, SortFn } from '@tanstack/vue-table'
import { computed, watch } from 'vue'

import { dependencyLabel } from '../../utils/findings-filters.ts'
import {
  evidenceLabels,
  evidenceOf,
  computedServices,
  severityRank,
  tierRank,
} from '../../utils/findings-order.ts'
import { nextSort, sortKeys } from '../../utils/findings-sort.ts'
import type { FindingsSort } from '../../utils/findings-sort.ts'
import {
  branchLabel,
  remediationLabels,
  remediationRank,
  remediationTarget,
  repositoryLabel,
  severityLabels,
  wrapSegments,
} from './finding-row.ts'
import type { FindingRow } from './finding-row.ts'

const { rows, sort } = defineProps<{
  readonly rows: readonly FindingRow[]
  /** The page's sort; the column headers change it. */
  readonly sort: FindingsSort | null
}>()
const emit = defineEmits<{ open: [row: FindingRow]; sort: [sort: FindingsSort | null] }>()

const features = tableFeatures({ rowSortingFeature, sortedRowModel: createSortedRowModel() })
type Features = typeof features
const byText =
  (read: (row: FindingRow) => string): SortFn<Features, FindingRow> =>
  (left: Row<Features, FindingRow>, right: Row<Features, FindingRow>) =>
    read(left.original).localeCompare(read(right.original))
const byNumber =
  (read: (row: FindingRow) => number): SortFn<Features, FindingRow> =>
  (left: Row<Features, FindingRow>, right: Row<Features, FindingRow>) =>
    read(left.original) - read(right.original)
// The rows arrive in the page's order; a sorted column reorders them and a third click restores it.
const columns = [
  {
    accessorFn: (row: FindingRow) => row.finding.severity,
    header: 'Severity',
    id: 'severity',
    // Ascending is least severe first, as in findings-sort.ts.
    sortFn: byNumber((row) => -severityRank[row.finding.severity]),
  },
  {
    accessorFn: (row: FindingRow) => row.finding.name,
    header: 'Package',
    id: 'package',
    sortFn: byText((row) => row.finding.name),
  },
  {
    accessorFn: (row: FindingRow) => row.finding.advisory,
    enableSorting: false,
    header: 'Advisory',
    id: 'advisory',
  },
  {
    accessorFn: (row: FindingRow) => row.exposure.tier,
    header: 'Where',
    id: 'where',
    sortFn: byNumber((row) => tierRank[row.exposure.tier]),
  },
  {
    accessorFn: (row: FindingRow) => row.finding.remediation.state,
    header: 'Remediation',
    id: 'fix',
    sortFn: byNumber((row) => remediationRank[row.finding.remediation.state]),
  },
  {
    accessorFn: (row: FindingRow) => repositoryLabel(row.finding.repository),
    header: 'Repository',
    id: 'repository',
    sortFn: byText((row) => repositoryLabel(row.finding.repository)),
  },
]
const data = computed(() => [...rows])
const table = useTable({ columns, data, features, getRowId: (row: FindingRow) => row.key })
const sortable = new Set<string>(sortKeys.advisories)

watch(
  () => sort,
  (next) => {
    if (next === null) {
      table.resetSorting(true)
    } else {
      table.setSorting([{ desc: next.desc, id: next.key }])
    }
  },
  { immediate: true },
)

function sortBy(id: string): void {
  const key = sortKeys.advisories.find((candidate) => candidate === id)
  if (key !== undefined) {
    emit('sort', nextSort(sort, key))
  }
}

const sortLabels = { asc: 'ascending', desc: 'descending' } as const

function ariaSort(sorted: false | 'asc' | 'desc'): 'ascending' | 'descending' | undefined {
  return sorted === false ? undefined : sortLabels[sorted]
}

function mark(sorted: false | 'asc' | 'desc'): string {
  if (sorted === false) {
    return ''
  }
  return sorted === 'asc' ? ' ↑' : ' ↓'
}

function where(row: FindingRow): string {
  const { locations } = row.finding
  const rebuilt = computedServices(row.repository)
  const images = locations
    .filter((place) => place.kind === 'image')
    .map((place) => (rebuilt.has(place.path) ? `${place.path} (computed)` : place.path))
  const lockfiles = locations
    .filter((place) => place.kind === 'lockfile')
    .map((place) => `${place.path} (${dependencyLabel(place)})`)
  return [...images, ...lockfiles].join(', ')
}

const observationLabels = {
  'not-observed': 'not seen in an image',
  observed: '',
  unknown: 'images unknown',
} as const
</script>

<template>
  <div class="findings-table-wrap">
    <table class="findings-table">
      <caption class="visually-hidden">
        Findings, shipped first, then resolved, then declared for runtime or development, each by
        severity. Column headers sort.
      </caption>
      <thead>
        <tr v-for="group in table.getHeaderGroups()" :key="group.id">
          <th
            v-for="header in group.headers"
            :key="header.id"
            scope="col"
            :class="`col-${header.id}`"
            :aria-sort="ariaSort(header.column.getIsSorted())"
          >
            <button
              v-if="sortable.has(header.id)"
              type="button"
              class="sort-button"
              @click="sortBy(header.id)"
            >
              {{ header.column.columnDef.header
              }}<span class="sort-mark" aria-hidden="true">{{
                mark(header.column.getIsSorted())
              }}</span>
            </button>
            <template v-else>{{ header.column.columnDef.header }}</template>
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="row in table.getRowModel().rows"
          :key="row.id"
          :class="{ 'finding-ignored': row.original.finding.ignored !== null }"
        >
          <td class="col-severity">
            <span class="severity-tag" :data-severity="row.original.finding.severity">{{
              severityLabels[row.original.finding.severity]
            }}</span>
          </td>
          <td class="col-package">
            <button type="button" class="finding-open" @click="emit('open', row.original)">
              <template
                v-for="(part, index) in wrapSegments(row.original.finding.name)"
                :key="index"
                ><wbr v-if="index > 0" />{{ part }}</template
              >&#32;<span class="finding-version"
                ><template
                  v-for="(part, index) in wrapSegments(row.original.finding.version)"
                  :key="index"
                  ><wbr v-if="index > 0" />{{ part }}</template
                ></span
              >
            </button>
            <span class="finding-sub">{{
              row.original.finding.ecosystem || 'Unknown ecosystem'
            }}</span>
          </td>
          <td class="col-advisory">
            <span class="finding-id"
              ><template
                v-for="(part, index) in wrapSegments(row.original.finding.advisory)"
                :key="index"
                ><wbr v-if="index > 0" />{{ part }}</template
              ></span
            >
            <span v-if="row.original.finding.cves.length" class="finding-sub">{{
              row.original.finding.cves.slice(0, 2).join(', ') +
              (row.original.finding.cves.length > 2
                ? ` +${row.original.finding.cves.length - 2}`
                : '')
            }}</span>
            <span v-if="row.original.finding.ignored" class="finding-sub finding-ignore-note"
              >Ignored in CI</span
            >
          </td>
          <td class="col-where">
            <span
              >{{ evidenceLabels[evidenceOf(row.original.exposure.tier)]
              }}<template
                v-if="
                  row.original.exposure.tier !== 'resolved' &&
                  observationLabels[row.original.exposure.observation]
                "
                >, {{ observationLabels[row.original.exposure.observation] }}</template
              ></span
            >
            <span class="finding-sub finding-where">{{ where(row.original) }}</span>
          </td>
          <td class="col-fix">
            <span class="remediation-state" :data-state="row.original.finding.remediation.state">{{
              remediationLabels[row.original.finding.remediation.state]
            }}</span>
            <span v-if="remediationTarget(row.original)" class="finding-sub"
              >to {{ remediationTarget(row.original) }}</span
            >
            <span
              v-if="row.original.finding.branch?.state === 'fixed'"
              class="finding-sub finding-dropped"
              >{{ branchLabel(row.original) }}</span
            >
          </td>
          <td class="col-repository">{{ repositoryLabel(row.original.finding.repository) }}</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
