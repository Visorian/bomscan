<script setup lang="ts" vapor>
import { useTemplateRef, watch } from 'vue'

import { sections } from '../../composables/use-navigation.ts'
import type { Section } from '../../composables/use-navigation.ts'
import SettingsNav from '../settings/SettingsNav.vue'
import AppIcon from './AppIcon.vue'

const open = defineModel<boolean>('open', { required: true })
const { active, currentSetting, connection, connected, checking, mobile } = defineProps<{
  readonly active: Section
  readonly currentSetting: string
  readonly connection: string
  readonly connected: boolean
  readonly checking: boolean
  readonly mobile: boolean
}>()
const emit = defineEmits<{ navigate: [section: Section] }>()
const dock = useTemplateRef<HTMLElement>('dock')
const toggle = useTemplateRef<HTMLButtonElement>('toggle')

function closeOutside(event: Event): void {
  if (event.target instanceof Node && !dock.value?.contains(event.target)) {
    open.value = false
  }
}

watch(
  open,
  (shown, _, cleanup) => {
    if (!shown) {
      return
    }
    const controller = new AbortController()
    const { signal } = controller
    document.addEventListener('pointerdown', closeOutside, { signal })
    document.addEventListener('focusin', closeOutside, { signal })
    document.addEventListener(
      'keydown',
      (event) => {
        // The first Escape closes a repository's menu, the next one this panel.
        if (event.key === 'Escape' && !dock.value?.querySelector(':popover-open')) {
          open.value = false
          toggle.value?.focus()
        }
      },
      { signal },
    )
    cleanup(() => controller.abort())
    dock.value?.querySelector('.nav-body')?.scrollTo({ top: 0 })
    dock.value?.querySelector<HTMLElement>('[aria-current="page"]')?.focus({ preventScroll: true })
  },
  { flush: 'post' },
)
</script>

<template>
  <div ref="dock" class="nav-dock" :class="{ open }">
    <div id="navigation-panel" class="nav-body" :inert="mobile && !open">
      <nav class="section-nav" aria-label="Sections">
        <template v-for="section in sections" :key="section.id">
          <Teleport v-if="section.id === 'settings'" to=".topbar" defer :disabled="!mobile">
            <a
              class="connection"
              href="#settings-github"
              :data-state="checking ? 'checking' : connected ? 'connected' : 'disconnected'"
              @click.left.exact="open = false"
              ><span class="connection-dot" aria-hidden="true" />{{ connection }}</a
            >
          </Teleport>
          <a
            class="section-link"
            :href="`#${section.id}`"
            :aria-current="active === section.id ? 'page' : undefined"
            @click.left.exact.prevent="emit('navigate', section.id)"
            ><svg
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path :d="section.icon" /></svg
            >{{ section.label }}</a
          >
        </template>
      </nav>
      <SettingsNav
        v-if="mobile"
        :current="active === 'settings' ? currentSetting : ''"
        @picked="open = false"
      />
      <div id="menu-repositories" />
    </div>
    <div class="nav-footer">
      <a v-if="open" class="menu-add" href="#findings-add" @click="open = false">
        <AppIcon name="add" /> Add repository
      </a>
      <button
        ref="toggle"
        type="button"
        class="nav-toggle"
        aria-controls="navigation-panel"
        :aria-expanded="open"
        :aria-label="open ? 'Close navigation menu' : 'Open navigation menu'"
        :title="open ? 'Close menu' : 'Open menu'"
        @click="open = !open"
      >
        <svg
          viewBox="0 0 20 20"
          fill="none"
          stroke="currentColor"
          stroke-width="1.5"
          aria-hidden="true"
        >
          <rect x="3" y="4" width="14" height="12" rx="2" />
          <path d="M12 4v12" />
        </svg>
      </button>
    </div>
  </div>
</template>
