<script setup lang="ts" vapor>
import { useId } from 'vue'

const { anchor, title, dirty, busy, error, feedback, saveLabel } = defineProps<{
  /** The section's id, which the page's section list links to. */
  readonly anchor: string
  readonly title: string
  readonly dirty: boolean
  /** While true, the form waits for a save or for GitHub. */
  readonly busy: boolean
  readonly error: string
  readonly feedback: string
  readonly saveLabel: string
}>()
const emit = defineEmits<{ save: [] }>()
defineSlots<{
  readonly default: () => unknown
  readonly description: () => unknown
  readonly notices?: () => unknown
  readonly actions?: () => unknown
}>()
const titleId = useId()
</script>

<template>
  <section :id="anchor" class="settings-section" :aria-labelledby="titleId" tabindex="-1">
    <div class="settings-section-heading">
      <div class="settings-title-row">
        <h2 :id="titleId">{{ title }}</h2>
        <span v-if="dirty" class="settings-unsaved">Unsaved changes</span>
      </div>
      <p><slot name="description" /></p>
    </div>
    <slot name="notices" />
    <form @submit.prevent="emit('save')">
      <fieldset :disabled="busy" class="settings-fields">
        <slot />
        <div class="settings-footer">
          <button class="button button-primary" type="submit" :disabled="!dirty">
            {{ saveLabel }}
          </button>
          <slot name="actions" />
        </div>
      </fieldset>
      <p v-if="error" role="alert" class="settings-feedback error">{{ error }}</p>
      <p v-else-if="feedback" role="status" class="settings-feedback">{{ feedback }}</p>
    </form>
  </section>
</template>
