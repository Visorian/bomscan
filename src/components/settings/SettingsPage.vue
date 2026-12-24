<script setup lang="ts" vapor>
import { computed, ref, watch } from 'vue'

import type { ApplicationStatus } from '../../../server/status.ts'
import { pages } from '../../composables/engine.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import AppIcon from '../app/AppIcon.vue'
import ComputedSboms from './ComputedSboms.vue'
import ContainerImages from './ContainerImages.vue'
import GitHubSettings from './GitHubSettings.vue'
import ImportedTargets from './ImportedTargets.vue'
import ServiceWorkspaces from './ServiceWorkspaces.vue'
import SettingsNav from './SettingsNav.vue'

const { active, current, mobile, error, loading, status, scanVersion } = defineProps<{
  readonly scanVersion: number
  readonly current: string
  readonly active: boolean
  readonly mobile: boolean
  readonly error: string | null
  readonly loading: boolean
  readonly status: ApplicationStatus | null
}>()
const emit = defineEmits<{ refresh: [] }>()
const { errors, imports, load, settings } = useSettingsSession()
watch(
  () => scanVersion,
  () => {
    if (pages && imports.targets.value) {
      void imports.load()
    }
  },
)

// The button stays enabled while checking, so it keeps keyboard focus.
function check(): void {
  if (!loading) {
    emit('refresh')
  }
}
const statusReady = computed(() => status !== null || error !== null)
// Keep drafts mounted while switching sections.
const opened = ref(new Set<string>())
watch(
  () => current,
  (id) => {
    opened.value.add(id)
    if (id === 'settings-imports' && !imports.targets.value && !imports.loading.value) {
      void imports.load()
    }
  },
  { immediate: true },
)

watch(
  [() => active, () => current, () => settings.value !== null && statusReady.value],
  () => {
    if (active && settings.value && statusReady.value) {
      document.getElementById(current)?.focus({ preventScroll: true })
      scrollTo({ top: 0, behavior: 'instant' })
    }
  },
  { flush: 'post' },
)
</script>

<template>
  <section id="settings" class="section" aria-labelledby="settings-heading" tabindex="-1">
    <div class="page-heading">
      <div>
        <h1 id="settings-heading">Settings</h1>
        <p v-if="!pages && status">
          Local server · {{ status.runtime.name }}
          {{ status.runtime.version }}
        </p>
      </div>
      <div class="page-actions">
        <button v-if="!pages" type="button" class="button" :aria-disabled="loading" @click="check">
          <AppIcon name="refresh" :class="{ spinning: loading }" />
          {{ loading ? 'Checking…' : 'Reload status' }}
        </button>
      </div>
    </div>
    <p v-if="error" class="notice error" role="alert">
      <AppIcon name="warning" /><span>{{ error }}</span>
    </p>
    <p v-else-if="!status" role="status" class="settings-help">Checking the server…</p>
    <div class="settings-layout">
      <SettingsNav v-if="settings && !mobile" :current="current" />
      <div class="settings-page">
        <p v-if="errors.load" class="notice error" role="alert">
          <AppIcon name="warning" /><span
            >{{ errors.load }}
            <button type="button" class="text-button" @click="load">Try again</button></span
          >
        </p>
        <p v-else-if="!settings || !statusReady" role="status" class="settings-help">
          Loading settings…
        </p>
        <template v-else>
          <ContainerImages
            v-if="!pages"
            v-show="current === 'settings-imports'"
            :acr-login-server="status?.runtime.acrLoginServer"
          />
          <div v-if="!pages" v-show="current === 'settings-computed'">
            <ComputedSboms
              :active="active && current === 'settings-computed'"
              :revision="settings.revision"
            />
          </div>
          <div v-if="opened.has('settings-github')" v-show="current === 'settings-github'">
            <GitHubSettings
              :login="status?.github.login"
              :connected="status?.github.connected === true"
              @changed="emit('refresh')"
            />
          </div>
          <div v-if="opened.has('settings-imports')" v-show="current === 'settings-imports'">
            <ImportedTargets />
          </div>
          <div v-if="!pages" v-show="current === 'settings-workspaces'">
            <ServiceWorkspaces :active="active && current === 'settings-workspaces'" />
          </div>
        </template>
      </div>
    </div>
  </section>
</template>
