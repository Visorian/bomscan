<script setup lang="ts" vapor>
import { computed, onScopeDispose, ref, shallowRef, useId, useTemplateRef } from 'vue'

import { archiveSupported, direct, pages } from '../../composables/engine.ts'
import { downloadSbom, FILE_EXTENSION } from '../../composables/use-imports.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'

const { browser } = defineProps<{ readonly browser: boolean }>()
const ids = useId()
const {
  busy,
  cancel,
  error,
  feedback,
  load,
  loading,
  progress,
  removeTarget,
  submitImport,
  targets,
} = useSettingsSession().imports
onScopeDispose(cancel)

const targetName = ref('')
const exampleTarget = 'reloader-example'
const hasExample = computed(() => targets.value?.some((item) => item.name === exampleTarget))
const fetchingExample = ref(false)
const jsonFormats = '.json,application/json,application/vnd.cyclonedx+json'
const accepts = archiveSupported ? `${jsonFormats},.tar,application/x-tar` : jsonFormats
const picker = useTemplateRef<HTMLInputElement>('picker')
const uploads = shallowRef<readonly File[]>([])
const filesText = ref('')
const imagesText = ref('')
const sbomRefsText = ref('')
const platform = ref('')
const sbomRepo = ref('')
const publicKeysText = ref('')
const scanMissing = ref(false)

function splitLines(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
}

function parsePublicKeyInputs(text: string): string[] {
  const trimmed = text.trim()
  if (trimmed === '') {
    return []
  }
  if (trimmed.includes('-----BEGIN ')) {
    return [trimmed]
  }
  return splitLines(trimmed)
}

const hasRegistryInput = computed(
  () => imagesText.value.trim() !== '' || sbomRefsText.value.trim() !== '',
)
const hasInput = computed(() => {
  const hasFiles = pages || browser ? uploads.value.length > 0 : filesText.value.trim() !== ''
  return targetName.value.trim() !== '' && (hasFiles || (!direct.value && hasRegistryInput.value))
})
const replacing = computed(() =>
  targets.value?.some((item) => item.name === targetName.value.trim()),
)

function chooseFiles(): void {
  uploads.value = Array.from(picker.value?.files ?? [])
  const first = uploads.value[0]
  if (direct.value && first && targetName.value.trim() === '') {
    targetName.value = first.name
      .replace(FILE_EXTENSION, '')
      .toLowerCase()
      .replaceAll(/[^a-z0-9]+/gu, '-')
      .replaceAll(/^-|-$/gu, '')
      .slice(0, 200)
  }
}

function formatTime(value: number): string {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

async function submit(): Promise<void> {
  if (!hasInput.value || busy.value || !targets.value || loading.value) {
    return
  }
  if (
    !direct.value &&
    browser &&
    publicKeysText.value.trim() &&
    !publicKeysText.value.includes('-----BEGIN ')
  ) {
    error.value = 'Paste a PEM public key for verification.'
    return
  }
  const ok = await submitImport({
    files: pages || browser ? [] : splitLines(filesText.value),
    uploads: pages || browser ? uploads.value : [],
    images: direct.value ? [] : splitLines(imagesText.value),
    platform: direct.value ? '' : platform.value.trim(),
    publicKeys: direct.value ? [] : parsePublicKeyInputs(publicKeysText.value),
    sbomReferences: direct.value ? [] : splitLines(sbomRefsText.value),
    sbomRepo: direct.value ? '' : sbomRepo.value.trim(),
    scanMissing: !direct.value && scanMissing.value,
    target: targetName.value.trim(),
  })
  if (ok) {
    targetName.value = ''
    if (picker.value) {
      picker.value.value = ''
    }
    uploads.value = []
    filesText.value = ''
    imagesText.value = ''
    sbomRefsText.value = ''
    platform.value = ''
    sbomRepo.value = ''
    publicKeysText.value = ''
    scanMissing.value = false
  }
}

async function example(): Promise<void> {
  if (busy.value || !targets.value || hasExample.value) {
    return
  }
  fetchingExample.value = true
  try {
    const response = await fetch('./reloader.cdx.json')
    if (!response.ok) {
      throw new Error('Could not load the example SBOM.')
    }
    await submitImport({
      files: [],
      uploads: [new File([await response.blob()], 'reloader.cdx.json')],
      images: [],
      publicKeys: [],
      sbomReferences: [],
      scanMissing: false,
      target: exampleTarget,
    })
  } catch {
    error.value = 'Could not load the Reloader example SBOM. Try again.'
  } finally {
    fetchingExample.value = false
  }
}

async function download(repository: string, name: string): Promise<void> {
  try {
    await downloadSbom(repository, `${name}.sbom.json`)
  } catch (error_) {
    error.value = error_ instanceof Error ? error_.message : 'Could not download the SBOM.'
  }
}

async function remove(name: string): Promise<void> {
  if (!busy.value) {
    await removeTarget(name)
  }
}
</script>

<template>
  <section
    id="settings-imports"
    class="settings-section"
    :aria-labelledby="`${ids}-title`"
    tabindex="-1"
  >
    <div class="settings-section-heading">
      <div class="settings-title-row">
        <h2 :id="`${ids}-title`">
          <template v-if="direct">{{
            archiveSupported ? 'Image archives and SBOMs' : 'SBOM files'
          }}</template>
          <template v-else>Saved images and advanced imports</template>
        </h2>
      </div>
      <p v-if="direct">
        Files stay on this device. Bomscan sends package names, versions and ecosystems to OSV. View
        results in <a href="#findings">Findings</a> and <a href="#inventory">Inventory</a>.
      </p>
      <p v-else>
        Group images under a target name, import SBOMs or verify signatures. View results in
        <a href="#findings">Findings</a> and <a href="#inventory">Inventory</a>.
      </p>
    </div>

    <div v-if="loading || targets?.length" class="imports-list">
      <p v-if="loading && targets === null" class="settings-help" role="status">
        Loading imported targets…
      </p>
      <ul v-else-if="targets !== null" class="imports-targets" aria-label="Imported targets">
        <li v-for="item in targets" :key="item.name" class="imports-target-row">
          <div class="imports-target-info">
            <span class="imports-target-name">{{ item.name }}</span>
            <span class="imports-target-meta">
              {{ item.kind }} · {{ item.images.length }}
              {{ item.images.length === 1 ? 'image' : 'images' }} · {{ item.packages }}
              {{ item.packages === 1 ? 'package' : 'packages' }} · {{ item.findings }}
              {{ item.findings === 1 ? 'finding' : 'findings' }} · imported
              {{ formatTime(item.importedAt) }}
            </span>
            <span v-if="item.matchError" class="imports-target-error error">
              Match error: {{ item.matchError }}
            </span>
          </div>
          <button
            v-if="direct"
            type="button"
            class="text-button"
            :disabled="busy"
            :aria-label="`Download SBOM for ${item.name}`"
            @click="download(item.storageKey, item.name)"
          >
            Download SBOM
          </button>
          <button
            type="button"
            class="button"
            :disabled="busy"
            :aria-label="`Remove imported target ${item.name}`"
            @click="remove(item.name)"
          >
            Remove
          </button>
        </li>
      </ul>
    </div>

    <p v-if="!loading && targets === null" role="alert" class="settings-feedback error">
      {{ error }} <button type="button" class="text-button" @click="load">Try again</button>
    </p>
    <form v-else class="imports-form" @submit.prevent="submit">
      <fieldset :disabled="busy || loading || fetchingExample" class="settings-fields">
        <label class="settings-field" :for="`${ids}-target`">
          <span>Target name</span>
          <input
            :id="`${ids}-target`"
            v-model="targetName"
            type="text"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            required
            placeholder="my-platform"
          />
          <span v-if="replacing" class="settings-unsaved">
            Importing again replaces the existing target and its findings.
          </span>
        </label>

        <label v-if="!direct" class="settings-field" :for="`${ids}-images`">
          <span>Images from GHCR, Docker Hub or another OCI registry</span>
          <textarea
            :id="`${ids}-images`"
            v-model="imagesText"
            rows="2"
            spellcheck="false"
            placeholder="ghcr.io/stakater/reloader:v1.4.25"
          />
          <span class="settings-help"
            >Enter one image per line with a tag or digest. Use <code>service=image</code> to name a
            service.</span
          >
        </label>

        <label v-if="!direct" class="imports-checkbox" :for="`${ids}-scan-missing`">
          <input :id="`${ids}-scan-missing`" v-model="scanMissing" type="checkbox" />
          <span>Scan image layers if no published SBOM is available (unsigned imports only)</span>
        </label>

        <label v-if="pages || browser" class="settings-field" :for="`${ids}-files`">
          <span>{{ archiveSupported ? 'Image archives or SBOM files' : 'SBOM files' }}</span>
          <input
            :id="`${ids}-files`"
            ref="picker"
            type="file"
            :accept="accepts"
            multiple
            @change="chooseFiles"
          />
          <span class="settings-help">
            <template v-if="archiveSupported"
              >Choose a single-image Docker or OCI <code>.tar</code> archive or an SBOM.
            </template>
            JSON formats include CycloneDX<template v-if="direct">, SPDX 2</template> and
            <code>bomscan-sboms.json</code>.
          </span>
        </label>
        <label v-else class="settings-field" :for="`${ids}-files`">
          <span>SBOM file paths on the server</span>
          <textarea
            :id="`${ids}-files`"
            v-model="filesText"
            rows="2"
            spellcheck="false"
            placeholder="/path/to/service.cdx.json"
          />
          <span class="settings-help"
            >Enter one CycloneDX or <code>bomscan-sboms.json</code> path per line. Use
            <code>service=/path</code> to name a service.</span
          >
        </label>

        <details v-if="!direct" class="imports-advanced">
          <summary>
            SBOM artifacts and verification<span v-if="sbomRefsText.trim()"> · Included</span>
          </summary>
          <div class="imports-advanced-fields">
            <p class="settings-help">
              Enter one reference per line. Use <code>service=reference</code> to name a service.
            </p>
            <label class="settings-field" :for="`${ids}-sbom-refs`">
              <span>SBOM artifact references</span>
              <textarea
                :id="`${ids}-sbom-refs`"
                v-model="sbomRefsText"
                rows="2"
                spellcheck="false"
                placeholder="ghcr.io/org/sboms:v1"
              />
            </label>

            <details>
              <summary>Platform and verification options</summary>
              <div class="imports-advanced-fields">
                <label class="settings-field" :for="`${ids}-platform`">
                  <span>Platform (default <code>linux/amd64</code>)</span>
                  <input
                    :id="`${ids}-platform`"
                    v-model="platform"
                    type="text"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder="linux/amd64"
                  />
                </label>

                <label class="settings-field" :for="`${ids}-sbom-repo`">
                  <span>Fallback SBOM repository</span>
                  <input
                    :id="`${ids}-sbom-repo`"
                    v-model="sbomRepo"
                    type="text"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder="registry.example.com/org/sboms"
                  />
                </label>

                <label class="settings-field" :for="`${ids}-public-keys`">
                  <span
                    >PEM public key<template v-if="!browser">
                      or server file paths (one per line)</template
                    ></span
                  >
                  <textarea
                    :id="`${ids}-public-keys`"
                    v-model="publicKeysText"
                    rows="3"
                    spellcheck="false"
                    placeholder="-----BEGIN PUBLIC KEY-----"
                  />
                </label>
              </div>
            </details>
          </div>
        </details>

        <div class="settings-footer">
          <button class="button button-primary" type="submit" :disabled="!hasInput || busy">
            {{
              busy
                ? 'Importing…'
                : replacing
                  ? 'Replace target'
                  : direct
                    ? 'Scan files'
                    : 'Import target'
            }}
          </button>
          <button v-if="direct && !hasExample" class="text-button" type="button" @click="example">
            Scan Reloader example
          </button>
        </div>
      </fieldset>
      <div v-if="progress" class="imports-progress">
        <span role="status">{{ progress }}</span>
        <button type="button" class="text-button" @click="cancel">Cancel scan</button>
      </div>
      <p v-else-if="error" role="alert" class="settings-feedback error">{{ error }}</p>
      <p v-else-if="feedback" role="status" class="settings-feedback">
        {{ feedback }} <a v-if="direct" href="#findings">Open Findings</a>
      </p>
    </form>
  </section>
</template>

<style scoped>
.imports-list {
  margin-bottom: 18px;
}
.imports-progress {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
  overflow-wrap: anywhere;
}
.imports-targets {
  display: grid;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}
.imports-target-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  background: var(--sunken);
}
.imports-target-info {
  display: grid;
  gap: 2px;
  min-width: 0;
  overflow-wrap: anywhere;
}
.imports-target-name {
  font-weight: 600;
}
.imports-target-meta {
  color: var(--muted);
  font-size: var(--text-sm);
}
.imports-target-error {
  font-size: var(--text-sm);
}
.imports-advanced {
  min-width: 0;
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  padding: 10px 12px;
}
.imports-advanced summary {
  cursor: pointer;
  font-weight: 600;
}
.imports-advanced-fields {
  display: grid;
  gap: 12px;
  margin-top: 12px;
}
.imports-checkbox {
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-size: var(--text-sm);
}
.imports-form .settings-help {
  font-weight: 400;
}
.imports-form input[type='file'] {
  padding: 0;
  text-overflow: ellipsis;
}
.imports-form input::file-selector-button {
  height: 100%;
  margin-right: 10px;
  padding: 0 12px;
  border: none;
  border-right: 1px solid var(--line-strong);
  color: var(--text);
  background: var(--raised);
  font: inherit;
  font-weight: 600;
  cursor: pointer;
}
</style>
