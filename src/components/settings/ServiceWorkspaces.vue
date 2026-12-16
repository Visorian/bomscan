<script setup lang="ts" vapor>
import { computed, ref, useId, watch } from 'vue'

import type {
  RepositoryMappings,
  ServiceMapping,
  WorkspaceRef,
} from '../../../server/inventory-mapping.ts'
import { useServiceMappings } from '../../composables/use-inventory.ts'
import SettingsSection from './SettingsSection.vue'

const { active } = defineProps<{ readonly active: boolean }>()
const { busy, error, feedback, load, repositories, save } = useServiceMappings()
const ids = useId()
/** Edited choices by `repository service`; a value is 'proposed', 'none' or a workspace as JSON. */
const edits = ref<Record<string, string>>({})

function refValue(workspace: WorkspaceRef): string {
  return JSON.stringify([workspace.lockfile, workspace.workspace])
}

function savedValue(service: ServiceMapping): string {
  if (service.chosen === null) {
    return 'proposed'
  }
  return service.chosen === 'none' ? 'none' : refValue(service.chosen)
}

function key(repository: string, service: string): string {
  return `${repository} ${service}`
}

function current(repository: RepositoryMappings, service: ServiceMapping): string {
  return edits.value[key(repository.repository, service.service)] ?? savedValue(service)
}

function choose(repository: RepositoryMappings, service: ServiceMapping, value: string): void {
  edits.value = { ...edits.value, [key(repository.repository, service.service)]: value }
}

function proposedLabel(repository: RepositoryMappings, service: ServiceMapping): string {
  const { proposed } = service
  const match =
    proposed === null
      ? undefined
      : repository.candidates.find(
          (candidate) =>
            candidate.lockfile === proposed.lockfile && candidate.workspace === proposed.workspace,
        )
  return `Proposed: ${match?.label ?? 'every lockfile, no workspace matches the name'}`
}

const changes = computed(() =>
  (repositories.value ?? []).flatMap((repository) =>
    repository.services.flatMap((service) => {
      const value = current(repository, service)
      if (value === savedValue(service)) {
        return []
      }
      let mapping: unknown = value
      if (value !== 'proposed' && value !== 'none') {
        const [lockfile, workspace]: unknown[] = JSON.parse(value)
        mapping = { lockfile, workspace }
      }
      return [{ mapping, repository: repository.repository, service: service.service }]
    }),
  ),
)

async function submit(): Promise<void> {
  await save(changes.value)
  if (!error.value) {
    edits.value = {}
  }
}

watch(
  () => active,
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
    anchor="settings-workspaces"
    title="Service workspaces"
    :dirty="changes.length > 0"
    :busy="busy"
    :error="error"
    :feedback="feedback"
    :save-label="busy ? 'Saving…' : 'Save workspaces'"
    @save="submit"
  >
    <template #description>
      Choose which workspace <a href="#inventory">Inventory</a> compares with each image. By
      default, bomscan matches the service name to a workspace or directory. If there’s no match, it
      compares every lockfile in the repository.
    </template>
    <p v-if="repositories === null" class="settings-help">Loading services…</p>
    <p v-else-if="!repositories.length" class="settings-help">
      No selected repository has an image inventory yet. Services appear here after a
      <a href="#findings">refresh</a> reads their image SBOMs. You can also
      <a href="#settings-computed">compute SBOMs from Dockerfiles</a>.
    </p>
    <fieldset
      v-for="repository in repositories ?? []"
      :key="repository.repository"
      class="service-workspaces"
    >
      <legend>{{ repository.repository }}</legend>
      <label
        v-for="service in repository.services"
        :key="service.service"
        class="settings-field"
        :for="`${ids}-${repository.repository}-${service.service}`"
      >
        <span
          >{{ service.service
          }}<span v-if="service.source === 'missing'" class="service-workspaces-missing">
            The chosen workspace is no longer on the branch.</span
          ></span
        >
        <select
          :id="`${ids}-${repository.repository}-${service.service}`"
          :value="current(repository, service)"
          @change="choose(repository, service, ($event.target as HTMLSelectElement).value)"
        >
          <option value="proposed">{{ proposedLabel(repository, service) }}</option>
          <option value="none">Every lockfile of the repository</option>
          <option
            v-for="candidate in repository.candidates"
            :key="refValue(candidate)"
            :value="refValue(candidate)"
          >
            {{ candidate.label }}
          </option>
        </select>
      </label>
    </fieldset>
  </SettingsSection>
</template>

<style scoped>
.service-workspaces {
  display: grid;
  gap: 12px;
  min-width: 0;
  margin: 0;
  padding: 0;
  border: 0;
}
.service-workspaces legend {
  margin-bottom: 8px;
  padding: 0;
  font-size: var(--text-md);
  font-weight: 500;
  overflow-wrap: anywhere;
}
.service-workspaces-missing {
  margin-left: 8px;
  color: var(--danger);
  font-size: var(--text-sm);
}
</style>
