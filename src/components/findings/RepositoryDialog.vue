<script setup lang="ts" vapor>
import { onMounted, ref, useTemplateRef, watch } from 'vue'

import type { ApplicationStatus } from '../../../server/status.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import AppIcon from '../app/AppIcon.vue'
import RepositorySettings from '../settings/RepositorySettings.vue'

const { open, status } = defineProps<{
  readonly open: boolean
  readonly status: ApplicationStatus | null
}>()
const emit = defineEmits<{ close: [] }>()
const { errors, load, settings } = useSettingsSession()
const dialog = useTemplateRef<HTMLDialogElement>('dialog')
// Mounting the picker lists the connection's repositories, so wait until someone asks for it.
const opened = ref(false)

function show(): void {
  if (open) {
    opened.value = true
    dialog.value?.showModal()
  } else {
    dialog.value?.close()
  }
}
watch(() => open, show, { flush: 'post' })
// GitHub's redirect loads the page with the dialog's address, before the watcher sees a change.
onMounted(show)

// Leaving through a link closes the dialog too, and the address is already right then.
function closed(): void {
  if (open) {
    emit('close')
  }
}
</script>

<template>
  <dialog
    ref="dialog"
    class="repository-dialog"
    aria-labelledby="repository-dialog-title"
    @close="closed"
  >
    <div class="repository-dialog-head">
      <h2 id="repository-dialog-title">Choose repositories</h2>
      <button
        type="button"
        class="button button-icon"
        aria-label="Close"
        title="Close"
        @click="dialog?.close()"
      >
        <AppIcon name="close" />
      </button>
    </div>
    <p v-if="errors.load" class="notice error" role="alert">
      <AppIcon name="warning" /><span
        >{{ errors.load }}
        <button type="button" class="text-button" @click="load">Try again</button></span
      >
    </p>
    <p v-else-if="!settings" role="status" class="settings-help">Loading settings…</p>
    <RepositorySettings v-else-if="opened" :connected="status?.github.connected === true" />
  </dialog>
</template>

<style scoped>
.repository-dialog {
  width: min(640px, calc(100vw - 28px));
  max-width: none;
  max-height: calc(100dvh - 40px);
  padding: 16px 22px 22px;
  overflow-y: auto;
  border: 1px solid var(--line-strong);
  border-radius: 14px;
  background: var(--surface);
  color: var(--text);
  box-shadow: 0 24px 70px #0005;
}
.repository-dialog::backdrop {
  background: #080b13a6;
}
.repository-dialog-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}
.repository-dialog-head .button {
  border-color: transparent;
  background: transparent;
}
.repository-dialog :deep(.settings-section) {
  padding: 0;
  border: 0;
  border-radius: 0;
}
</style>
