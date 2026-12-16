<script setup lang="ts" vapor>
import { computed, useId } from 'vue'

import { useRepositories } from '../../composables/use-repositories.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import PublicRepositories from './PublicRepositories.vue'
import SettingsSection from './SettingsSection.vue'

const {
  connected,
  browser,
  login: account,
} = defineProps<{
  readonly browser: boolean
  readonly login: string | undefined
  /** Whether the saved connection has its credentials. */
  readonly connected: boolean
}>()
const {
  busy,
  errors,
  feedback,
  githubDirty,
  owners,
  repositories,
  saveSelection,
  selectionDirty,
  settings,
} = useSettingsSession()
const app = computed(() => settings.value?.github.auth === 'app')
const canConnect = computed(() => {
  const github = settings.value?.github
  return app.value && github?.clientId !== '' && github?.hasClientSecret === true
})
const list = useRepositories(() => connected && !githubDirty.value)
const { catalog, connect, connecting, error, loading, query, refresh } = list
const ids = useId()
const wholeOwners = computed(() => new Set(owners.value))
const single = computed(() => new Set(repositories.value))
const available = computed(
  () =>
    new Set(
      catalog.value?.owners.flatMap((owner) => owner.repositories.map((entry) => entry.fullName)),
    ),
)
const listedOwners = computed(
  () => new Set(catalog.value?.owners.map((owner) => owner.login.toLowerCase())),
)
/**
 * The selection, whole owners first, listed above the long owner list so it is visible at once.
 * A name the loaded list lacks stays selected until unticked.
 */
const selection = computed(() => [
  ...owners.value.map((name) => ({
    label: `All of ${name}`,
    name,
    readable: catalog.value === null || listedOwners.value.has(name),
  })),
  ...repositories.value.map((name) => ({
    label: name,
    name,
    readable: catalog.value === null || available.value.has(name),
  })),
])
const unreadable = computed(() => selection.value.some((entry) => !entry.readable))

function toggleOwner(login: string): void {
  const owner = login.toLowerCase()
  if (wholeOwners.value.has(owner)) {
    owners.value = owners.value.filter((entry) => entry !== owner)
    return
  }
  owners.value = [...owners.value, owner]
  // The owner includes its repositories, so single picks of it are no longer needed.
  repositories.value = repositories.value.filter((name) => !name.startsWith(`${owner}/`))
}

function toggleRepository(name: string): void {
  repositories.value = single.value.has(name)
    ? repositories.value.filter((entry) => entry !== name)
    : [...repositories.value, name]
}

function untick(name: string): void {
  if (name.includes('/')) {
    toggleRepository(name)
  } else {
    owners.value = owners.value.filter((entry) => entry !== name)
  }
}

function counted(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`
}

function chosen(login: string, names: readonly { readonly fullName: string }[]): number {
  return wholeOwners.value.has(login.toLowerCase())
    ? names.length
    : names.filter((entry) => single.value.has(entry.fullName)).length
}
</script>

<template>
  <PublicRepositories :login="account" />
  <SettingsSection
    v-if="connected"
    anchor="settings-connected"
    title="Connected repositories"
    :dirty="selectionDirty"
    :busy="busy !== null || githubDirty"
    :error="errors.selection"
    :feedback="feedback.selection"
    :save-label="busy === 'selection' ? 'Checking access…' : 'Save selection'"
    @save="saveSelection"
  >
    <template #description>
      Choose repositories here to read private code or published GitHub Actions SBOMs with your
      <a href="#settings-github">saved connection</a>. Save the selection when you're done.
    </template>
    <template #actions>
      <a v-if="feedback.selection && !selectionDirty" class="text-button" href="#findings"
        >Open Findings</a
      >
    </template>
    <template #notices>
      <div class="repository-actions">
        <button
          type="button"
          class="button"
          :aria-disabled="!connected || githubDirty || loading"
          @click="!connected || githubDirty || loading ? undefined : refresh()"
        >
          {{ loading ? 'Loading repositories…' : 'Refresh list' }}
        </button>
        <button
          v-if="app && !browser"
          type="button"
          class="button"
          :aria-disabled="!canConnect || githubDirty || selectionDirty || connecting"
          @click="
            !canConnect || githubDirty || selectionDirty || connecting ? undefined : connect()
          "
        >
          {{ connecting ? 'Opening GitHub…' : 'Connect through GitHub' }}
        </button>
      </div>
      <p v-if="githubDirty" class="settings-help repository-notice">
        Save the changes under <a href="#settings-github">GitHub access</a> before choosing
        repositories.
      </p>
      <p v-if="error" role="alert" class="settings-feedback error repository-notice">
        {{ error }} The saved selection is unchanged.
      </p>
    </template>

    <div class="repository-selected">
      <div class="repository-picker-heading">
        <h3>Selected through your connection</h3>
        <span
          >{{ counted(owners.length, 'whole owner', 'whole owners') }},
          {{ counted(repositories.length, 'single repository', 'single repositories') }}</span
        >
      </div>
      <ul v-if="selection.length" aria-label="Selected owners and repositories">
        <li v-for="entry in selection" :key="entry.name">
          <label
            ><input type="checkbox" checked @change="untick(entry.name)" /><span>{{
              entry.label
            }}</span
            ><span v-if="!entry.readable" class="repository-visibility">Can't read now</span></label
          >
        </li>
      </ul>
      <p v-else class="repository-empty">Nothing selected yet. Tick repositories below.</p>
      <p v-if="unreadable" class="settings-help">
        The connection can't read the ones marked. They stay selected until you untick them.
      </p>
    </div>
    <div class="repository-picker-heading">
      <h3>Choose repositories</h3>
    </div>
    <label class="settings-field"
      ><span>Find repositories</span
      ><input v-model="query" type="search" autocomplete="off" placeholder="owner/repository"
    /></label>
    <div class="repository-list">
      <section
        v-for="owner in list.owners.value"
        :key="owner.login"
        class="repository-owner"
        :aria-label="owner.login"
      >
        <div class="repository-owner-heading">
          <input
            :id="`${ids}-${owner.login}`"
            type="checkbox"
            :checked="wholeOwners.has(owner.login.toLowerCase())"
            :disabled="owner.problem !== null && !wholeOwners.has(owner.login.toLowerCase())"
            @change="toggleOwner(owner.login)"
          />
          <h4>
            <label :for="`${ids}-${owner.login}`">All of {{ owner.login }}</label>
          </h4>
          <span class="repository-owner-count"
            >{{ chosen(owner.login, owner.repositories) }} of {{ owner.repositories.length }}</span
          >
          <a
            v-if="owner.manageUrl"
            :href="owner.manageUrl"
            target="_blank"
            rel="noopener noreferrer"
            >Manage <span aria-hidden="true">↗</span></a
          >
        </div>
        <p v-if="owner.problem" class="repository-owner-empty">{{ owner.problem }}</p>
        <ul v-else-if="owner.repositories.length" :aria-label="`Repositories of ${owner.login}`">
          <li v-for="entry in owner.repositories" :key="entry.fullName">
            <label
              ><input
                type="checkbox"
                :checked="wholeOwners.has(owner.login.toLowerCase()) || single.has(entry.fullName)"
                :disabled="wholeOwners.has(owner.login.toLowerCase())"
                :aria-label="entry.fullName"
                @change="toggleRepository(entry.fullName)"
              /><span>{{ entry.fullName.slice(owner.login.length + 1) }}</span
              ><span class="repository-visibility">{{
                entry.private ? 'Private' : 'Public'
              }}</span></label
            >
          </li>
        </ul>
        <p v-else class="repository-owner-empty">No repository of this account is readable yet.</p>
      </section>
      <p v-if="!list.owners.value.length" class="repository-empty">
        {{
          loading
            ? 'Loading repositories…'
            : catalog?.owners.length
              ? 'No repositories match this search.'
              : 'No repositories are listed for this connection.'
        }}
      </p>
    </div>
    <a
      v-if="catalog?.installUrl"
      class="repository-install"
      :href="catalog.installUrl"
      target="_blank"
      rel="noopener noreferrer"
      >Install the App on another account <span aria-hidden="true">↗</span></a
    >
  </SettingsSection>
</template>

<style scoped>
@import '../../styles/media.css';
#settings-connected {
  margin-top: var(--section-gap);
}
.repository-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 16px;
}
.repository-notice {
  margin: 0 0 16px;
}
.repository-picker-heading {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
}
.repository-picker-heading h3 {
  font-size: var(--text-base);
  font-weight: 500;
}
.repository-picker-heading > span {
  color: var(--faint);
  font-size: var(--text-sm);
}
.repository-list {
  max-height: min(420px, 50dvh);
  overflow-y: auto;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
}
.repository-selected {
  display: grid;
  gap: 8px;
}
.repository-selected ul {
  max-height: min(240px, 30dvh);
  overflow-y: auto;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
}
.repository-selected li + li {
  border-top: 1px solid var(--line);
}
.repository-selected .settings-help,
.repository-selected .repository-empty {
  margin: 0;
  padding: 0;
}
.repository-list ul,
.repository-selected ul {
  list-style: none;
  margin: 0;
  padding: 0;
}
.repository-owner + .repository-owner,
.repository-list li {
  border-top: 1px solid var(--line);
}
.repository-owner-heading {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px 8px;
  background: var(--raised);
}
.repository-owner-heading h4 {
  margin: 0;
  font-size: var(--text-md);
  font-weight: 500;
  overflow-wrap: anywhere;
}
.repository-owner-heading label {
  cursor: pointer;
}
.repository-owner-count {
  margin-left: auto;
  color: var(--faint);
  font-size: var(--text-sm);
}
.repository-owner-heading a,
.repository-install {
  color: var(--muted);
  font-size: var(--text-sm);
  text-decoration: underline;
  text-underline-offset: 3px;
}
.repository-install {
  justify-self: start;
}
.repository-owner-empty,
.repository-empty {
  margin: 0;
  padding: 11px 14px;
  border-top: 1px solid var(--line);
  color: var(--muted);
  font-size: var(--text-sm);
}
.repository-empty {
  border-top: 0;
}
.repository-list li label,
.repository-selected label {
  display: flex;
  align-items: start;
  gap: 10px;
  padding: 9px 14px;
  cursor: pointer;
  font-size: var(--text-md);
}
.repository-list li label:hover {
  background: var(--raised);
}
.repository-list input,
.repository-selected input {
  flex-shrink: 0;
  width: 15px;
  height: 15px;
  margin: 2px 0 0;
  accent-color: var(--text);
}
.repository-list label > span,
.repository-selected label > span {
  min-width: 0;
  overflow-wrap: anywhere;
}
.repository-visibility {
  margin-left: auto;
  color: var(--faint);
  font-size: var(--text-sm);
}
@media (--phone) {
  .repository-picker-heading {
    flex-direction: column;
    gap: 2px;
  }
}
</style>
