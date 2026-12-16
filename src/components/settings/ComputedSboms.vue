<script setup lang="ts" vapor>
import { computed, ref, useId, watch } from 'vue'

import type { ComputedDockerfile, ComputedRepository } from '../../../shared/computed-model.ts'
import { mode } from '../../composables/engine.ts'
import { useComputedSettings } from '../../composables/use-computed.ts'
import type { ComputedChange } from '../../composables/use-computed.ts'
import SettingsSection from './SettingsSection.vue'

const { active, revision } = defineProps<{ readonly active: boolean; readonly revision: number }>()
const { busy, error, feedback, load, save, settings } = useComputedSettings()
const ids = useId()
/** Edited switches by repository. */
const edits = ref<Record<string, ComputedChange>>({})

function saved(repository: ComputedRepository): ComputedChange {
  return {
    directories: repository.dockerfiles
      .filter((dockerfile) => dockerfile.context === 'directory')
      .map((dockerfile) => dockerfile.path),
    enabled: repository.enabled,
    excluded: repository.dockerfiles
      .filter((dockerfile) => !dockerfile.enabled)
      .map((dockerfile) => dockerfile.path),
    repository: repository.repository,
  }
}

function current(repository: ComputedRepository): ComputedChange {
  return edits.value[repository.repository] ?? saved(repository)
}

function samePaths(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((path) => right.includes(path))
}

function same(left: ComputedChange, right: ComputedChange): boolean {
  return (
    left.enabled === right.enabled &&
    samePaths(left.excluded, right.excluded) &&
    samePaths(left.directories, right.directories)
  )
}

/** The directory a Dockerfile sits in, or null at the repository root. */
function directoryOf(dockerfile: ComputedDockerfile): string | null {
  const end = dockerfile.path.lastIndexOf('/')
  return end === -1 ? null : dockerfile.path.slice(0, end)
}

function chooseContext(repository: ComputedRepository, path: string, value: string): void {
  const directories = current(repository).directories.filter((entry) => entry !== path)
  edit(repository, { directories: value === 'directory' ? [...directories, path] : directories })
}

function edit(repository: ComputedRepository, change: Partial<ComputedChange>): void {
  edits.value = { ...edits.value, [repository.repository]: { ...current(repository), ...change } }
}

function toggleDockerfile(repository: ComputedRepository, path: string): void {
  const { excluded } = current(repository)
  edit(repository, {
    excluded: excluded.includes(path)
      ? excluded.filter((entry) => entry !== path)
      : [...excluded, path],
  })
}

const changes = computed(() =>
  (settings.value?.repositories ?? []).flatMap((repository) => {
    const change = current(repository)
    return same(change, saved(repository)) ? [] : [change]
  }),
)

async function submit(): Promise<void> {
  await save(changes.value)
  if (!error.value) {
    edits.value = {}
  }
}

watch(
  () => [active, revision],
  () => {
    if (active && !busy.value) {
      void load()
    }
  },
  { immediate: true },
)
</script>

<template>
  <SettingsSection
    anchor="settings-computed"
    title="Computed SBOMs"
    :dirty="changes.length > 0"
    :busy="busy"
    :error="error"
    :feedback="feedback"
    :save-label="busy ? 'Saving…' : 'Save computed SBOMs'"
    @save="submit"
  >
    <template #description>
      Generate image SBOMs from Dockerfiles on the next refresh. No prebuilt application image is
      required.
      <template v-if="settings?.browser"
        >This overrides published SBOMs for enabled repositories.</template
      >
      <template v-else-if="settings">Published SBOMs take priority on the server.</template>
    </template>
    <template #actions>
      <a v-if="changes.length === 0" href="#findings" class="text-button">Back to Findings</a>
    </template>
    <template #notices>
      <div v-if="settings?.engine.runtime" class="computed-runtime">
        <p>
          <strong>Only enable trusted repositories.</strong> The experimental engine runs Dockerfile
          commands
          {{
            settings.browser ? "in this browser's Linux VM" : 'on the server with host networking'
          }}
          and may download base images and dependencies.
        </p>
        <p v-if="settings.browser" class="settings-help">
          WebAssembly · Linux arm64 ·
          {{
            mode === 'tailscale'
              ? 'Tailscale exit node · Tailnet policy applies'
              : 'Bomscan relay · Approved destinations only'
          }}
        </p>
        <p v-else>
          Engine runtime: <code>{{ settings.engine.runtime }}</code>,
          <template v-if="settings.engine.picked === 'auto'">picked by <code>auto</code>.</template>
          <template v-else>set by <code>BOMSCAN_ENGINE_RUNTIME</code>.</template>
        </p>
        <template v-if="settings.engine.nativeMissing.length">
          <p>This host failed the native check. It lacks:</p>
          <ul>
            <li v-for="item in settings.engine.nativeMissing" :key="item">{{ item }}</li>
          </ul>
        </template>
      </div>
      <div v-if="settings?.engine.missing.length" class="computed-missing" role="status">
        <p v-if="settings.engine.runtime === null">
          This server can't build with either engine runtime, so <code>auto</code> picked none.
        </p>
        <p v-else-if="!settings.browser">This server can't build with the engine yet.</p>
        <template v-for="group in settings.engine.missing" :key="group.runtime">
          <p>The <code>{{ group.runtime }}</code> runtime needs:</p>
          <ul>
            <li v-for="item in group.missing" :key="item">{{ item }}</li>
          </ul>
        </template>
      </div>
    </template>
    <p v-if="settings === null" class="settings-help">Loading repositories…</p>
    <p v-else-if="!settings.repositories.length" class="settings-help">
      <a href="#settings-repositories">Add a repository</a> with a Dockerfile, then
      <a href="#findings">refresh it in Findings</a> to discover its build files.
    </p>
    <fieldset
      v-for="repository in settings?.repositories ?? []"
      :key="repository.repository"
      class="computed-repository"
    >
      <legend>{{ repository.repository }}</legend>
      <label class="computed-switch" :for="`${ids}-${repository.repository}`">
        <input
          :id="`${ids}-${repository.repository}`"
          type="checkbox"
          role="switch"
          :checked="current(repository).enabled"
          :disabled="settings?.browser && settings.engine.missing.length > 0 && !repository.enabled"
          @change="edit(repository, { enabled: ($event.target as HTMLInputElement).checked })"
        />
        <span>{{
          settings?.browser ? 'Scan Dockerfiles in this browser' : 'Compute image SBOMs'
        }}</span>
      </label>
      <p v-if="repository.authoritative && !settings?.browser" class="settings-help">
        Its CI publishes <code>{{ repository.authoritative }}</code>, which bomscan reads instead.
        Computed SBOMs never replace it.
      </p>
      <p v-if="!repository.dockerfiles.length" class="settings-help">
        No Dockerfiles listed yet. When enabled, the first refresh runs all discovered Dockerfiles
        from the repository root.
      </p>
      <ul
        v-else
        class="computed-dockerfiles"
        :aria-label="`Dockerfiles of ${repository.repository}`"
      >
        <li v-for="dockerfile in repository.dockerfiles" :key="dockerfile.path">
          <label
            ><input
              type="checkbox"
              :checked="!current(repository).excluded.includes(dockerfile.path)"
              :disabled="!current(repository).enabled"
              @change="toggleDockerfile(repository, dockerfile.path)"
            /><code>{{ dockerfile.path }}</code
            ><span class="computed-service">service {{ dockerfile.service }}</span></label
          >
          <label
            v-if="directoryOf(dockerfile) !== null"
            class="computed-context"
            :for="`${ids}-${repository.repository}-${dockerfile.path}`"
          >
            <span>Build context</span>
            <select
              :id="`${ids}-${repository.repository}-${dockerfile.path}`"
              :value="
                current(repository).directories.includes(dockerfile.path) ? 'directory' : 'root'
              "
              :disabled="!current(repository).enabled"
              @change="
                chooseContext(
                  repository,
                  dockerfile.path,
                  ($event.target as HTMLSelectElement).value,
                )
              "
            >
              <option value="root">The repository root</option>
              <option value="directory">{{ directoryOf(dockerfile) }}/, its directory</option>
            </select>
          </label>
        </li>
      </ul>
    </fieldset>
  </SettingsSection>
</template>

<style scoped>
.computed-repository {
  display: grid;
  gap: 8px;
  min-width: 0;
  margin: 0;
  padding: 0;
  border: 0;
}
.computed-repository + .computed-repository {
  margin-top: 4px;
}
.computed-repository legend {
  width: 100%;
  border-top: 1px solid var(--line);
  margin-bottom: 8px;
  padding: 16px 0 0;
  font-size: var(--text-md);
  font-weight: 700;
  overflow-wrap: anywhere;
}
.computed-switch {
  display: flex;
  align-items: center;
  gap: 10px;
  cursor: pointer;
  min-height: 32px;
}
.computed-switch input {
  appearance: none;
  flex: none;
  width: 32px;
  height: 18px;
  margin: 0;
  padding: 3px;
  border-radius: 12px;
  background: var(--line-strong);
  cursor: inherit;
}
.computed-switch input::before {
  content: '';
  display: block;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: var(--text);
}
.computed-switch input:checked {
  background: var(--accent);
}
.computed-switch input:checked::before {
  transform: translateX(14px);
  background: var(--on-accent);
}
.computed-switch input:disabled {
  opacity: 0.5;
  cursor: default;
}
@media (forced-colors: active) {
  .computed-switch input {
    appearance: auto;
  }
  .computed-switch input::before {
    display: none;
  }
}
.computed-dockerfiles label {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 8px;
}
.computed-dockerfiles {
  display: grid;
  gap: 6px;
  margin: 0;
  padding: 0 0 0 38px;
  list-style: none;
}
.computed-dockerfiles code,
.computed-repository p code,
.computed-runtime code,
.computed-missing code {
  font-family: ui-monospace, monospace;
  font-size: var(--text-sm);
  overflow-wrap: anywhere;
}
.computed-context {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 8px;
  margin: 4px 0 0 24px;
  color: var(--muted);
  font-size: var(--text-sm);
}
.computed-context select {
  max-width: 100%;
  min-height: 32px;
  padding: 4px 8px;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius-md);
  color: var(--text);
  background: var(--surface);
  font: inherit;
}
.computed-service {
  color: var(--muted);
  font-size: var(--text-sm);
}
.computed-runtime,
.computed-missing {
  display: grid;
  gap: 4px;
  margin: 0 0 16px;
  font-size: var(--text-sm);
}
.computed-missing {
  padding: 10px 14px;
  border: 1px solid color-mix(in oklab, var(--warning) 35%, var(--line));
  border-radius: var(--radius-md);
  background: var(--warning-soft);
  overflow-wrap: anywhere;
}
.computed-runtime p,
.computed-runtime ul,
.computed-missing p,
.computed-missing ul {
  margin: 0;
}
.computed-runtime ul,
.computed-missing ul {
  padding-left: 20px;
}
</style>
