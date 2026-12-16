<script setup lang="ts" vapor>
import { settingsSections } from '../../composables/use-navigation.ts'

const { current } = defineProps<{ readonly current: string }>()
const emit = defineEmits<{ picked: [] }>()
</script>

<template>
  <nav class="settings-nav" aria-label="Settings sections">
    <ul>
      <li v-for="part in settingsSections" :key="part.id">
        <a
          :href="`#${part.id}`"
          :aria-current="current === part.id ? 'location' : undefined"
          @click.left.exact="emit('picked')"
          ><svg
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            stroke-width="1.2"
            stroke-linejoin="round"
            aria-hidden="true"
          >
            <path :d="part.icon" /></svg
          >{{ part.label }}</a
        >
      </li>
    </ul>
  </nav>
</template>
