<script setup lang="ts" vapor>
import { computed, reactive, ref, useId } from 'vue'

import type { BuildRequest } from '../../../shared/findings-model.ts'
import { publicRepositoryNames } from '../../../shared/settings-model.ts'
import { apiRequest } from '../../composables/api-request.ts'
import { buildMode, canBuild, chooseMode, jspi, pages } from '../../composables/engine.ts'
import type { BuildState } from '../../composables/use-build.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import { buildModes } from '../../utils/build-scans.ts'
import { localProblem } from '../../utils/github-limit.ts'
import AppIcon from '../app/AppIcon.vue'

const { build, busy, connected } = defineProps<{
  readonly build: BuildState
  /** Whether any scan runs. */
  readonly busy: boolean
  /** Whether a GitHub connection lists repositories to pick from. */
  readonly connected: boolean
}>()
const emit = defineEmits<{ scan: [name: string]; build: [source: BuildRequest | File] }>()
const { busy: saving, errors, savePublic, settings } = useSettingsSession()
const id = useId()
const draft = ref('')
const invalid = ref('')
const optionsOpen = ref(false)
const defaults: Required<Omit<BuildRequest, 'repository' | 'scripts'>> = {
  directory: '',
  entry: '',
  pythonVersion: '',
  ref: '',
}
const options = reactive({ ...defaults })
// The guest that runs build scripts needs JSPI.
const scripts = ref<NonNullable<BuildRequest['scripts']>>(jspi ? 'run' : 'auto')
const hints = {
  run: "Runs the project's build script when supported and scans the files it generates. This can take several minutes.",
  auto: 'May skip the build script to save time and miss bundled dependencies.',
  skip: 'Skips the build script. Bundled dependencies may be missing.',
}
const changed = computed(() => JSON.stringify(options) !== JSON.stringify(defaults))
const problem = computed(() => invalid.value || localProblem(errors.public))
const waiting = computed(() => busy || saving.value !== null || settings.value === null)
const whitespace = /\s+/u

function edited(): void {
  invalid.value = ''
  errors.public = ''
}

// Single-line inputs strip line breaks. Preserve each repository when pasting a list.
function paste(event: ClipboardEvent): void {
  const text = event.clipboardData?.getData('text')?.trim()
  if (text && text.includes('\n')) {
    event.preventDefault()
    edited()
    draft.value = text.split(whitespace).join(' ')
  }
}

function buildRequest(repository: string): BuildRequest {
  return {
    directory: options.directory.trim(),
    entry: options.entry.trim(),
    pythonVersion: options.pythonVersion.trim() || '3.14',
    ref: options.ref.trim(),
    repository,
    scripts: scripts.value,
  }
}

async function submit(): Promise<void> {
  if (waiting.value || !draft.value.trim()) {
    return
  }
  edited()
  let names: string[]
  try {
    names = publicRepositoryNames(draft.value.trim().split(whitespace))
  } catch {
    invalid.value = 'Enter owner/repo or a GitHub URL.'
    return
  }
  const [name] = names
  if (name === undefined) {
    return
  }
  if (buildMode.value) {
    if (names.length > 1) {
      invalid.value = 'Build one repository at a time.'
      return
    }
    draft.value = ''
    emit('build', buildRequest(name))
    return
  }
  const selected = settings.value?.selection.publicRepositories ?? []
  const added = names.filter((entry) => !selected.includes(entry))
  if (added.length > 0) {
    await savePublic([...selected, ...added])
    if (errors.public) {
      return
    }
  }
  draft.value = ''
  if (names.length === 1) {
    emit('scan', name)
  }
}

async function cancel(): Promise<void> {
  if (build.running.value) {
    build.cancel()
  } else {
    await apiRequest('/api/direct/cancel', { method: 'POST' })
  }
}

function scanBinary(event: Event): void {
  const field = event.target
  if (field instanceof HTMLInputElement && field.files?.[0]) {
    emit('build', field.files[0])
    field.value = ''
  }
}
</script>

<template>
  <section class="repository-input" aria-label="Scan a repository">
    <form class="repository-input-row" @submit.prevent="submit">
      <div v-if="pages" class="segmented" role="group" aria-label="Scan mode">
        <button
          type="button"
          :aria-pressed="!buildMode"
          title="Read the repository's lockfiles"
          :disabled="build.running.value"
          @click="chooseMode(false)"
        >
          <AppIcon name="lockfile" />Lockfiles
        </button>
        <button
          type="button"
          :aria-pressed="buildMode"
          :disabled="!canBuild || build.running.value"
          :title="
            canBuild
              ? 'Build the project in this tab and scan what it ships'
              : 'Needs HTTPS, WebAssembly and web workers'
          "
          @click="chooseMode(true)"
        >
          <AppIcon name="engine" />Build
        </button>
      </div>
      <select
        v-if="buildMode"
        v-model="scripts"
        class="input repository-input-scripts"
        aria-label="Build type"
        :aria-describedby="jspi ? `${id}-scripts` : undefined"
        :disabled="build.running.value"
      >
        <option v-for="(label, value) in buildModes" :key="value" :value="value">
          {{ label }}
        </option>
      </select>
      <label class="repository-input-field">
        <AppIcon name="github" />
        <span class="visually-hidden">Public GitHub repository</span>
        <input
          id="findings-add"
          v-model="draft"
          class="input"
          placeholder="owner/repo or URL"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          :disabled="build.running.value"
          :aria-invalid="problem !== ''"
          :aria-describedby="problem ? `${id}-problem` : undefined"
          @input="edited"
          @paste="paste"
        />
      </label>
      <div class="repository-input-actions">
        <button
          v-if="buildMode"
          type="button"
          class="button button-icon"
          :class="{ changed }"
          :aria-expanded="optionsOpen"
          :aria-controls="`${id}-options`"
          aria-label="Build options"
          title="Build options"
          @click="optionsOpen = !optionsOpen"
        >
          <AppIcon name="options" />
        </button>
        <a
          v-if="connected"
          class="button button-icon"
          href="#repositories"
          aria-label="Choose from your GitHub connection"
          title="Choose from your GitHub connection"
          ><AppIcon name="repository"
        /></a>
        <a
          class="button button-icon"
          href="#settings-imports"
          aria-label="Import an image or SBOM"
          title="Import an image or SBOM"
          ><AppIcon name="import"
        /></a>
        <a
          v-if="!pages"
          class="button button-icon"
          href="#settings-computed"
          aria-label="Dockerfile scans"
          title="Dockerfile scans"
          ><AppIcon name="image"
        /></a>
        <button v-if="pages && busy" type="button" class="button" @click="cancel">Cancel</button>
        <button
          v-else
          type="submit"
          class="button button-primary"
          :disabled="waiting || !draft.trim()"
        >
          <AppIcon v-if="saving === 'public'" name="refresh" class="spinning" />
          <span :class="{ 'visually-hidden': saving === 'public' }">Scan</span>
        </button>
      </div>
    </form>
    <fieldset
      v-if="buildMode && optionsOpen"
      :id="`${id}-options`"
      class="repository-input-options"
      :disabled="busy"
    >
      <legend class="visually-hidden">Build options</legend>
      <label
        >Branch, tag or commit<input
          v-model="options.ref"
          class="input"
          spellcheck="false"
          placeholder="Default branch"
      /></label>
      <label
        >Directory<input
          v-model="options.directory"
          class="input"
          spellcheck="false"
          placeholder="Root"
      /></label>
      <label
        >Entry point<input
          v-model="options.entry"
          class="input"
          spellcheck="false"
          placeholder="Auto, or src/main.ts, uv.lock…"
      /></label>
      <label
        >Python<input
          v-model="options.pythonVersion"
          class="input"
          spellcheck="false"
          autocomplete="off"
          placeholder="3.14"
      /></label>
      <label
        >Or a local Rust binary<input
          type="file"
          class="input"
          title="A Linux executable built with cargo auditable. It stays on this device."
          @change="scanBinary"
      /></label>
    </fieldset>
    <p v-if="problem" :id="`${id}-problem`" class="error" role="alert">{{ problem }}</p>
    <p v-else-if="buildMode && !jspi" class="repository-input-hint">
      <AppIcon name="warning" />This browser can build Python, Rust and Go projects, but not bundle
      JavaScript.
    </p>
    <p v-else-if="buildMode" :id="`${id}-scripts`" class="repository-input-hint">
      {{
        options.entry.trim()
          ? 'The entry point replaces the project build script. Bundled dependencies may be missing.'
          : hints[scripts]
      }}
    </p>
  </section>
</template>

<style scoped>
@import '../../styles/media.css';
.repository-input {
  margin-bottom: 12px;
  padding: 12px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
}
.repository-input-row,
.repository-input-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.segmented button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
}
.segmented button[aria-pressed='true'] svg {
  color: var(--accent);
}
.segmented button:disabled {
  color: var(--faint);
}
.repository-input-actions > button:last-child {
  min-width: 76px;
}
.repository-input-scripts {
  width: auto;
  flex-shrink: 0;
}
.repository-input-field {
  position: relative;
  flex: 1;
  min-width: 0;
}
.repository-input-field svg {
  position: absolute;
  top: 50%;
  left: 10px;
  color: var(--faint);
  transform: translateY(-50%);
  pointer-events: none;
}
.repository-input-field .input {
  padding-left: 34px;
}
.repository-input-field .input:disabled {
  background: var(--sunken);
}
.changed {
  color: var(--accent);
}
.repository-input-options {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr));
  gap: 10px 12px;
  min-width: 0;
  margin: 12px 0 0;
  padding: 12px 0 0;
  border: 0;
  border-top: 1px solid var(--line);
}
.repository-input-options label {
  display: grid;
  gap: 4px;
  min-width: 0;
  color: var(--muted);
  font-size: var(--text-sm);
  font-weight: 600;
}
.repository-input-options .input {
  min-width: 0;
  width: 100%;
  font-weight: 400;
}
.repository-input-options input[type='file'] {
  padding: 5px;
}
.repository-input > p {
  margin: 8px 0 0;
  font-size: var(--text-sm);
}
.repository-input-hint {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--muted);
}
.repository-input-hint svg {
  flex-shrink: 0;
  color: var(--warning);
}
@media (--phone) {
  .repository-input-row {
    flex-wrap: wrap;
  }
  .segmented {
    flex: 1 0 100%;
  }
  .segmented button {
    flex: 1;
  }
  .repository-input-scripts,
  .repository-input-field {
    flex-basis: 100%;
  }
  .repository-input-actions {
    width: 100%;
  }
  .repository-input-actions > .button:last-child {
    margin-left: auto;
  }
}
</style>
