<script setup lang="ts" vapor>
import { computed, ref, useId, watch } from 'vue'

import { useSettingsSession } from '../../composables/use-settings.ts'
import { imageReference, projectImage, releaseImages } from '../../utils/project-images.ts'
import AppIcon from '../app/AppIcon.vue'

const { acrLoginServer, showImports } = defineProps<{
  readonly acrLoginServer: string | undefined
  readonly showImports: boolean
}>()
const { busy: saving, errors, settings, savePublic, imports } = useSettingsSession()
const { busy, loading, targets, submitImport, error, feedback, load } = imports
const id = useId()
const repositories = computed(() => settings.value?.selection.publicRepositories ?? [])
const registries = computed(() => [
  { host: 'docker.io', label: 'Docker Hub' },
  { host: 'ghcr.io', label: 'GHCR' },
  ...(acrLoginServer ? [{ host: acrLoginServer, label: 'ACR' }] : []),
])
const host = ref('docker.io')
const drafts = ref<Record<string, string>>({})
const scanning = ref(false)
const failure = ref('')
const requestedRepo = ref('')

// A full reference pasted into the path field also selects its registry.
// Each registry retains its own draft when the user switches back.
const examples = computed(() =>
  releaseImages.filter((item) => item.image.startsWith(`${host.value}/`)),
)
const path = computed(
  () => drafts.value[host.value] ?? examples.value[0]?.image.slice(host.value.length + 1) ?? '',
)
const reference = computed(() => imageReference(host.value, path.value))
const project = computed(() => examples.value.find((item) => item.image === reference.value))

function setImage(value: string): void {
  const full = value.trim()
  const registry = registries.value.find((item) => full.startsWith(`${item.host}/`))
  if (registry) {
    host.value = registry.host
    drafts.value[registry.host] = full.slice(registry.host.length + 1)
  } else {
    drafts.value[host.value] = value
  }
}

function editImage(event: Event): void {
  const field = event.target
  if (field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement) {
    setImage(field.value)
    // Pasting the already selected image leaves the reactive path unchanged.
    if (field instanceof HTMLTextAreaElement && field.value !== path.value) {
      field.value = path.value
    }
  }
}

const image = computed(() =>
  reference.value ? projectImage(reference.value, targets.value ?? []) : undefined,
)
const canScan = computed(
  () => image.value && !image.value.conflict && image.value.target.length <= 200,
)

// A newly added repository may have a known release. Preserve custom image drafts.
watch(
  repositories,
  (next, previous) => {
    const added = releaseImages.find(
      (item) => next.includes(item.repository) && !previous?.includes(item.repository),
    )
    if (!added || scanning.value || !project.value) {
      return
    }
    const destination = added.image.slice(0, added.image.indexOf('/'))
    const draft = drafts.value[destination]
    if (
      draft === undefined ||
      releaseImages.some((item) => item.image === `${destination}/${draft}`)
    ) {
      setImage(added.image)
    }
  },
  { immediate: true },
)
watch(registries, (available) => {
  if (!available.some((item) => item.host === host.value)) {
    host.value = 'docker.io'
  }
})
watch([host, path], () => {
  failure.value = ''
  requestedRepo.value = ''
})

async function addRepo(repository: string): Promise<void> {
  requestedRepo.value = repository
  await savePublic([...repositories.value, repository])
}

async function scan(): Promise<void> {
  if (
    !targets.value ||
    loading.value ||
    busy.value ||
    !canScan.value ||
    !image.value ||
    !reference.value
  ) {
    return
  }
  scanning.value = true
  failure.value = ''
  const ok = await submitImport({
    target: image.value.target,
    images: [reference.value],
    platform: 'linux/amd64',
    scanMissing: true,
    files: [],
    uploads: [],
    sbomReferences: [],
    publicKeys: [],
  })
  // Keep the result with this image, outside the advanced import form.
  if (!ok) {
    failure.value = error.value
    error.value = ''
  }
  feedback.value = ''
  scanning.value = false
}
</script>

<template>
  <section class="settings-section projects" :aria-labelledby="id">
    <div class="settings-section-heading">
      <h2 :id="id">Container images</h2>
      <p>
        Bomscan reads the <code>linux/amd64</code> SBOM or scans the image layers if none is
        published.
      </p>
    </div>
    <form @submit.prevent="scan">
      <fieldset class="settings-fields" :disabled="scanning">
        <div class="image-options">
          <div class="registries" role="group" aria-label="Container registry">
            <button
              v-for="registry in registries"
              :key="registry.host"
              type="button"
              :aria-pressed="host === registry.host"
              @click="host = registry.host"
            >
              {{ registry.label }}
            </button>
          </div>
          <p v-if="host === acrLoginServer" class="settings-help">
            Azure Container Registry uses the Docker credentials on your server.
          </p>
          <label v-else class="settings-field">
            <select
              :value="project?.image ?? ''"
              aria-label="Example release image"
              @change="editImage"
            >
              <option value="" disabled>Choose an example</option>
              <option v-for="item in examples" :key="item.image" :value="item.image">
                Example · {{ item.component }}
              </option>
            </select>
          </label>
        </div>
        <div class="image-entry">
          <label class="settings-field">
            <span>Image with tag or digest</span>
            <span class="image-path" :class="{ azure: host === acrLoginServer }">
              <code>{{ host }}/</code>
              <textarea
                :value="path"
                rows="1"
                required
                autocapitalize="off"
                autocomplete="off"
                spellcheck="false"
                placeholder="team/image:tag"
                @input="editImage"
                @keydown.enter.prevent="scan"
              />
            </span>
          </label>
          <button
            type="submit"
            class="button button-primary"
            :disabled="busy || loading || !targets || !canScan"
          >
            <AppIcon :name="scanning ? 'refresh' : 'image'" :class="{ spinning: scanning }" />
            {{
              scanning
                ? 'Scanning…'
                : image?.existing && !image.conflict
                  ? 'Rescan image'
                  : 'Scan image'
            }}
          </button>
        </div>
      </fieldset>
    </form>
    <p v-if="!targets && !loading" role="alert" class="settings-feedback error">
      {{ error }} <button type="button" class="text-button" @click="load">Try again</button>
    </p>
    <p v-else-if="path.trim() && !reference" class="settings-feedback">
      Enter an image such as <code>team/api:v1</code> or use a full SHA-256 digest.
    </p>
    <p v-else-if="image && !canScan" role="alert" class="settings-feedback error">
      {{
        image.conflict
          ? `Another import uses ${image.target}.`
          : 'The generated target name is too long.'
      }}
      <a href="#settings-imports">Choose a different target name</a>.
    </p>
    <p v-else-if="scanning" role="status" class="settings-feedback">
      Checking the registry for an SBOM, scanning layers if needed and matching packages against
      OSV…
    </p>
    <p v-else-if="failure" role="alert" class="settings-feedback error">{{ failure }}</p>
    <p v-else-if="image?.existing" role="status" class="settings-feedback">
      {{ image.target }} · {{ image.existing.components }} components
      <span v-if="image.existing.matchError" class="error">· {{ image.existing.matchError }}</span>
      <span v-else-if="image.existing.matchedAt">· {{ image.existing.findings }} findings</span>
      · <a href="#inventory">Inventory</a> · <a href="#findings">Findings</a>
    </p>
    <p v-if="project" class="settings-help source-repo">
      <AppIcon name="repository" />
      {{ project.repository }}
      <a v-if="repositories.includes(project.repository)" href="#findings">View in Findings</a>
      <button
        v-else
        type="button"
        class="text-button"
        :disabled="saving !== null"
        @click="addRepo(project.repository)"
      >
        Add repo
      </button>
    </p>
    <p
      v-if="showImports && requestedRepo && errors.public"
      role="alert"
      class="settings-feedback error"
    >
      {{ errors.public }}
    </p>
    <p v-if="!showImports" class="settings-help custom-image">
      <a href="#settings-imports">Manage images and import SBOMs</a>
    </p>
  </section>
</template>

<style scoped>
@import '../../styles/media.css';
.image-options,
.image-entry,
.image-path {
  display: grid;
  min-width: 0;
  grid-template-columns: auto minmax(0, 1fr);
  align-items: center;
  gap: 12px;
}
.image-entry {
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: end;
}
.image-entry .button {
  min-height: 38px;
}
.registries {
  display: flex;
  padding: 3px;
  background: var(--sunken);
  border: 1px solid var(--line-strong);
  border-radius: var(--radius-md);
  gap: 3px;
}
.registries button {
  background: transparent;
  border: 0;
  flex: 1 0 auto;
  min-height: 30px;
  padding: 0 14px;
  color: var(--muted);
  font-weight: 600;
  border-radius: 4px;
}
.registries button:hover {
  color: var(--text);
  background: var(--raised);
}
.registries button[aria-pressed='true'] {
  color: var(--accent);
  background: color-mix(in srgb, var(--accent) 15%, transparent);
}
.image-path {
  gap: 0;
  background: var(--raised);
  border-radius: var(--radius-md);
}
.image-path code {
  max-width: 18em;
  padding: 0 10px;
  color: var(--muted);
  font-size: var(--text-sm);
}
.image-path textarea {
  field-sizing: content;
  resize: none;
  padding-block: 8px;
  min-height: 38px;
  line-height: 20px;
  overflow-wrap: anywhere;
}
@media (pointer: coarse) {
  .image-path textarea {
    min-height: 44px;
    padding-block: 11px;
  }
}
.source-repo {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  border-top: 1px solid var(--line);
  padding-top: 14px;
  margin-top: 18px;
}
.source-repo svg {
  flex: none;
  width: 16px;
  height: 16px;
}
.source-repo .text-button,
.source-repo a {
  margin-left: auto;
}
.custom-image {
  margin-top: 14px;
}
@media (--phone) {
  .image-entry,
  .image-options,
  .image-path.azure {
    grid-template-columns: minmax(0, 1fr);
    gap: 10px;
  }
  .image-path.azure code {
    padding-top: 8px;
    max-width: none;
  }
  .registries button {
    min-height: 36px;
    padding-inline: 8px;
  }
}
</style>
