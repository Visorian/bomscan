<script setup lang="ts" vapor>
import { useId } from 'vue'

const value = defineModel<string>({ required: true })
const remove = defineModel<boolean>('remove', { required: true })
const {
  label,
  saved,
  multiline = false,
} = defineProps<{
  readonly label: string
  readonly saved: boolean
  readonly multiline?: boolean
}>()
const inputId = useId()
</script>

<template>
  <div class="settings-key">
    <label :for="inputId" class="settings-field">
      <span
        >{{ saved ? `Replace ${label.toLowerCase()}` : label }}
        <span class="settings-saved-state">{{
          remove ? 'Will be removed' : saved ? 'Saved' : 'Not set'
        }}</span></span
      >
      <textarea
        v-if="multiline"
        :id="inputId"
        v-model="value"
        rows="4"
        autocomplete="off"
        spellcheck="false"
        :disabled="remove"
        :placeholder="saved ? 'Leave blank to keep the saved key' : 'Paste the PEM private key'"
      />
      <input
        v-else
        :id="inputId"
        v-model="value"
        type="password"
        autocomplete="new-password"
        :disabled="remove"
        :placeholder="
          saved ? 'Leave blank to keep the saved value' : `Enter the ${label.toLowerCase()}`
        "
      />
    </label>
    <label v-if="saved" class="settings-check"
      ><input v-model="remove" type="checkbox" />Remove the saved {{ label.toLowerCase() }}</label
    >
  </div>
</template>
