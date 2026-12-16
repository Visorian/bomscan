<script setup lang="ts" vapor>
import { onScopeDispose, shallowRef } from 'vue'

const { label, text } = defineProps<{
  /** The button's text, such as "Copy prompt". */
  readonly label: string
  /** What it describes to assistive technology, such as "Copy the prompt for 12 advisories". */
  readonly description: string
  readonly text: string
}>()
const state = shallowRef<'idle' | 'copied' | 'failed'>('idle')
let timer: ReturnType<typeof setTimeout> | null = null

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    state.value = 'copied'
  } catch {
    state.value = 'failed'
  }
  if (timer !== null) {
    clearTimeout(timer)
  }
  timer = setTimeout(() => {
    state.value = 'idle'
  }, 4000)
}
onScopeDispose(() => {
  if (timer !== null) {
    clearTimeout(timer)
  }
})
</script>

<template>
  <span class="copy-prompt">
    <button type="button" class="button" :aria-label="description" @click="copy">
      <span :class="{ 'copy-label-hidden': state !== 'idle' }">{{ label }}</span>
    </button>
    <span role="status" class="copy-state" :class="{ error: state === 'failed' }">
      <template v-if="state === 'copied'">Copied</template>
      <template v-else-if="state === 'failed'"
        >Copy failed<span class="visually-hidden">. The browser refused to copy.</span></template
      >
    </span>
  </span>
</template>
