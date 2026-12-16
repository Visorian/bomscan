<script setup lang="ts" vapor>
/*
 * The app's line icons on a 24 px grid. Each is decorative: the control around it carries the
 * name, so assistive technology skips the drawing.
 */
type IconName =
  | 'add'
  | 'chevron'
  | 'close'
  | 'engine'
  | 'filter'
  | 'image'
  | 'lockfile'
  | 'refresh'
  | 'repository'
  | 'search'
  | 'sort'
  | 'warning'

const { name } = defineProps<{ readonly name: IconName }>()

const paths: Readonly<Record<IconName, string>> = {
  add: 'M12 5v14M5 12h14',
  chevron: 'm9 6 6 6-6 6',
  close: 'M6 6l12 12M18 6 6 18',
  engine: 'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
  filter: 'M4 6h16M7 12h10M10 18h4',
  image: 'M4 7.5 12 3l8 4.5v9L12 21l-8-4.5zM4 7.5l8 4.5 8-4.5M12 12v9',
  lockfile: 'M7 3h7l5 5v13H7zM14 3v5h5M10 13h6M10 17h6',
  refresh: 'M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7',
  repository: 'M5 18V5a2 2 0 0 1 2-2h12v18H7a2 2 0 0 1 0-4h12M9 3v14M13 8h2',
  search: 'M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13ZM20 20l-4.8-4.8',
  sort: 'M8 20V4M4 8l4-4 4 4M16 4v16M12 16l4 4 4-4',
  warning: 'M12 4 2.8 20h18.4L12 4ZM12 10v4.5M12 17.2v.3',
}
</script>

<template>
  <svg
    width="16"
    height="16"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    focusable="false"
  >
    <path :d="paths[name]" />
  </svg>
</template>
