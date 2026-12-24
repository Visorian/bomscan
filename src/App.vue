<script setup lang="ts" vapor>
import { computed, onMounted, provide, ref } from 'vue'

import AppIcon from './components/app/AppIcon.vue'
import SectionNav from './components/app/SectionNav.vue'
import FindingsPage from './components/findings/FindingsPage.vue'
import RepositoryDialog from './components/findings/RepositoryDialog.vue'
import InventoryPage from './components/inventory/InventoryPage.vue'
import SettingsPage from './components/settings/SettingsPage.vue'
import { pages } from './composables/engine.ts'
import { useImports } from './composables/use-imports.ts'
import { useNavigation } from './composables/use-navigation.ts'
import { settingsSession, useSettings } from './composables/use-settings.ts'
import { useStatus } from './composables/use-status.ts'

const { activeSection, addingRepositories, currentSetting, mobile, menuOpen, navigate, visited } =
  useNavigation()
const { error, loading, refresh, status } = useStatus()
const targetVersion = ref(0)
const scanVersion = ref(0)
function targetsChanged(): void {
  targetVersion.value += 1
}
// Findings and Settings change the same selection, so they share its revision and drafts.
const session = useSettings((part) => {
  // A saved connection changes the status the top bar shows.
  void refresh()
  if (part !== 'github') {
    targetsChanged()
  }
}, useImports(targetsChanged))
provide(settingsSession, session)
function scanned(): void {
  scanVersion.value += 1
  if (status.value?.github.login !== undefined) {
    void refresh()
  }
}
const connected = computed(() => status.value?.github.connected === true)
const canRefresh = computed(
  () => connected.value || status.value?.github.publicRepositories === true,
)
const connection = computed(() => {
  if (status.value === null) {
    return error.value === null ? 'Checking connection' : 'Server unavailable'
  }
  if (status.value.github.login) {
    return `@${status.value.github.login}`
  }
  if (status.value.github.tokenConfigured) {
    return 'GitHub · Personal token'
  }
  if (connected.value) {
    return 'GitHub connected'
  }
  return pages ? 'Public GitHub access' : 'Sign in to GitHub'
})
onMounted(() => {
  void refresh()
  void session.load()
})
</script>

<template>
  <div class="app">
    <header class="topbar">
      <a
        class="wordmark"
        :href="pages ? './' : 'https://visorian.github.io/bomscan/'"
        title="About Bomscan"
        ><svg class="wordmark-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <rect x="3" y="4" width="18" height="4" rx="1.2" />
          <rect x="3" y="10" width="13" height="4" rx="1.2" />
          <rect x="3" y="16" width="8" height="4" rx="1.2" /></svg
        ><span class="wordmark-text">bomscan</span></a
      >
      <SectionNav
        v-model:open="menuOpen"
        :mobile="mobile"
        :active="activeSection"
        :current-setting="currentSetting"
        :connection="connection"
        :connected="connected || Boolean(status?.github.login || status?.github.tokenConfigured)"
        :checking="status === null && error === null"
        @navigate="navigate"
      />
      <a
        class="button button-icon topbar-github"
        href="https://github.com/Visorian/bomscan"
        target="_blank"
        rel="noopener noreferrer"
        aria-label="Bomscan on GitHub"
        title="Bomscan on GitHub"
        ><AppIcon name="github"
      /></a>
    </header>
    <main>
      <div v-show="activeSection === 'findings'" class="page">
        <FindingsPage
          :public-authenticated="Boolean(status?.github.login || status?.github.tokenConfigured)"
          :connected="canRefresh"
          :picker="connected"
          :reload-key="targetVersion"
          :in-menu="mobile"
          @scanned="scanned"
          @picked="navigate('findings')"
        />
      </div>
      <div v-if="visited.has('inventory')" v-show="activeSection === 'inventory'" class="page">
        <InventoryPage :connected="canRefresh" :reload-key="targetVersion + scanVersion" />
      </div>
      <div v-if="visited.has('settings')" v-show="activeSection === 'settings'" class="page">
        <SettingsPage
          :scan-version="scanVersion"
          :current="currentSetting"
          :mobile="mobile"
          :active="activeSection === 'settings'"
          :error="error"
          :loading="loading"
          :status="status"
          @refresh="refresh"
        />
      </div>
      <RepositoryDialog
        v-if="!pages"
        :open="addingRepositories"
        :status="status"
        @close="navigate('findings')"
      />
    </main>
  </div>
</template>
