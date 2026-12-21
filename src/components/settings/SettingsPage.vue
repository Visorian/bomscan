<script setup lang="ts" vapor>
import { computed, onMounted, provide, ref, watch } from 'vue'

import type { ApplicationStatus } from '../../../server/status.ts'
import {
  direct,
  canRunLinux,
  buildRunning,
  modeOpen,
  missing,
  pages,
  modeName,
  modeSummary,
} from '../../composables/engine.ts'
import { useImports } from '../../composables/use-imports.ts'
import { settingsSession, useSettings } from '../../composables/use-settings.ts'
import AppIcon from '../app/AppIcon.vue'
import ComputedSboms from './ComputedSboms.vue'
import ContainerImages from './ContainerImages.vue'
import GitHubSettings from './GitHubSettings.vue'
import ImportedTargets from './ImportedTargets.vue'
import RepositorySettings from './RepositorySettings.vue'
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
const emit = defineEmits<{ refresh: []; targetsChanged: [] }>()
const imports = useImports(() => emit('targetsChanged'))
watch(
  () => scanVersion,
  () => {
    if (direct.value && imports.targets.value) {
      void imports.load()
    }
  },
)
// A saved connection changes the status the top bar shows.
const session = useSettings((part) => {
  emit('refresh')
  if (part !== 'github') {
    emit('targetsChanged')
  }
}, imports)
const { errors, load, settings } = session
provide(settingsSession, session)

// The button stays enabled while checking, so it keeps keyboard focus.
function check(): void {
  if (!loading) {
    emit('refresh')
  }
}
const browser = computed(() => pages || status?.browserBuild === true)
const statusReady = computed(() => status !== null || error !== null)
// Keep drafts mounted and share saved images between the project picker and the import form.
const opened = ref(new Set<string>())
watch(
  () => current,
  (id) => {
    opened.value.add(id)
    if (
      (id === 'settings-repositories' || id === 'settings-imports') &&
      !imports.targets.value &&
      !imports.loading.value
    ) {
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

onMounted(() => {
  void load()
})
</script>

<template>
  <section id="settings" class="section" aria-labelledby="settings-heading" tabindex="-1">
    <div class="page-heading">
      <div>
        <h1 id="settings-heading">Settings</h1>
        <p v-if="pages" class="mode-summary"><strong>{{ modeName }}</strong> · {{ modeSummary }}</p>
        <p v-else-if="status">
          {{ browser ? 'Browser (Wasm)' : 'Local server' }} · {{ status.runtime.name }}
          {{ status.runtime.version }}
        </p>
      </div>
      <div class="page-actions">
        <button
          v-if="pages && (!direct || current !== 'settings-computed')"
          class="button"
          type="button"
          :disabled="buildRunning"
          @click="modeOpen = true"
        >
          <AppIcon name="engine" />Scan mode
        </button>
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
          <div v-show="current === 'settings-repositories'">
            <RepositorySettings
              :connected="status?.github.connected === true"
              :browser="browser"
              :login="status?.github.login"
            />
          </div>
          <ContainerImages
            v-if="!direct"
            v-show="current === 'settings-repositories' || current === 'settings-imports'"
            :acr-login-server="status?.runtime.acrLoginServer"
            :show-imports="current === 'settings-imports'"
          />
          <div v-show="current === 'settings-computed'">
            <section v-if="direct" id="settings-computed" class="settings-section" tabindex="-1">
              <div class="settings-section-heading">
                <h2>Computed SBOMs</h2>
                <p>
                  Choose Direct browser build to scan a public Go, JavaScript, TypeScript, Python or
                  Rust project in Findings. Python and Rust scans cover pinned dependencies.
                </p>
              </div>
              <div class="settings-fields">
                <p v-if="canRunLinux">
                  To run Dockerfile commands with network access or pull registry images, connect
                  the Linux engine to a Tailscale exit node. Only run Dockerfiles you trust.
                </p>
                <p v-else>The networked Linux engine requires {{ missing.join(', ') }}.</p>
                <div>
                  <button
                    class="button button-primary"
                    type="button"
                    :disabled="buildRunning"
                    @click="modeOpen = true"
                  >
                    <AppIcon name="engine" />Choose scan mode
                  </button>
                </div>
                <p><a href="#settings-imports">Scan an image or SBOM file</a></p>
              </div>
            </section>
            <ComputedSboms
              v-else
              :active="active && current === 'settings-computed'"
              :revision="settings.revision"
            />
          </div>
          <div v-if="opened.has('settings-github')" v-show="current === 'settings-github'">
            <GitHubSettings
              :login="status?.github.login"
              :browser="browser"
              :connected="status?.github.connected === true"
              @changed="emit('refresh')"
            />
          </div>
          <div v-if="opened.has('settings-imports')" v-show="current === 'settings-imports'">
            <ImportedTargets :browser="browser" />
          </div>
          <div v-if="!direct" v-show="current === 'settings-workspaces'">
            <ServiceWorkspaces :active="active && current === 'settings-workspaces'" />
          </div>
        </template>
      </div>
    </div>
  </section>
</template>
