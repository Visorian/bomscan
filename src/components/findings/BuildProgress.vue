<script setup lang="ts" vapor>
import { computed, nextTick, useId, useTemplateRef, watch } from 'vue'

import { ROOT_BUILD } from '../../../browser/pilot/messages.ts'
import type { WorkspaceOption } from '../../../browser/pilot/pnpm-workspace.ts'
import type { BuildState } from '../../composables/use-build.ts'
import { artifactLabels } from '../../utils/build-scans.ts'
import { plural } from '../../utils/findings-order.ts'
import AppIcon from '../app/AppIcon.vue'

const { build, expanded } = defineProps<{
  readonly build: BuildState
  readonly expanded: boolean
}>()
const output = useTemplateRef<HTMLPreElement>('output')
const question = useTemplateRef<HTMLDialogElement>('question')
const id = useId()

const places = new Map([
  [ROOT_BUILD, 'Runs the root build script'],
  ['.', 'Repository root'],
])

/** The full build comes first, then a package named like its repository. */
const packages = computed(() => {
  const main = build.name.value.split('/').at(-1)
  const options = build.workspace.value?.options ?? []
  const rank = ({ name, path }: WorkspaceOption) =>
    path === ROOT_BUILD ? 2 : Number(name === main)
  return options.toSorted((a, b) => rank(b) - rank(a))
})

watch(
  () => build.waiting.value,
  (waiting) => {
    if (waiting) {
      question.value?.showModal()
    } else {
      question.value?.close()
    }
  },
  { flush: 'post' },
)

// New lines keep the log at its end, unless the reader scrolled up.
watch(
  () => build.log.value.length,
  async () => {
    const pre = output.value
    if (pre && pre.scrollHeight - pre.clientHeight - pre.scrollTop <= 2) {
      await nextTick()
      pre.scrollTop = pre.scrollHeight
    }
  },
  { flush: 'pre' },
)
</script>

<template>
  <dialog
    ref="question"
    class="build-question"
    :aria-labelledby="id"
    @cancel.prevent="build.cancel()"
  >
    <template v-if="build.workspace.value">
      <h2 :id="id"><AppIcon name="image" />What do you want to scan in {{ build.name.value }}?</h2>
      <ul>
        <li v-for="item in packages" :key="item.path">
          <button type="button" @click="build.workspace.value?.choose(item.path)">
            <span
              ><strong>{{ item.name }}</strong
              ><span>{{ places.get(item.path) ?? item.path }}</span></span
            ><AppIcon name="chevron" />
          </button>
        </li>
      </ul>
      <div class="build-answers">
        <button type="button" class="button" @click="build.cancel()">Cancel build</button>
      </div>
    </template>
    <template v-else-if="build.approval.value">
      <h2 :id="id"><AppIcon name="import" />Allow {{ build.name.value }} to download this file?</h2>
      <code>{{ build.approval.value.url }}</code>
      <div class="build-answers">
        <button type="button" class="button" @click="build.approval.value?.answer(false)">
          Deny
        </button>
        <button type="button" class="button" @click="build.approval.value?.answer(true)">
          Allow
        </button>
      </div>
    </template>
  </dialog>
  <div v-if="expanded || build.errors.value.length" class="build-progress">
    <progress
      v-if="expanded && build.running.value"
      aria-label="Build progress"
      max="100"
      :value="build.progress.value"
    />
    <template v-if="!build.waiting.value">
      <p v-if="build.status.value" role="status" class="build-status">
        <AppIcon v-if="build.running.value" name="refresh" class="spinning" />
        <AppIcon v-else-if="build.progress.value === 100" name="check" />
        <strong v-if="build.running.value && build.name.value" :title="build.name.value">{{
          build.name.value
        }}</strong>
        <span :title="build.status.value">{{ build.status.value }}</span>
      </p>
    </template>
    <p v-for="problem in build.errors.value" :key="problem" class="error" role="alert">
      {{ problem }}
    </p>
    <div v-for="result in build.results.value" :key="result.name" class="build-result">
      <strong v-if="result.kind">{{ artifactLabels[result.kind] }}</strong>
      <span>{{
        result.components === undefined ? 'Unscanned' : plural(result.components, 'component')
      }}</span>
      <a v-if="result.artifact" :download="result.name" :href="result.artifact">{{
        result.name
      }}</a>
      <span v-else>{{ result.name }}</span>
      <a v-if="result.sbom" :download="result.filename" :href="result.sbom">SBOM</a>
      <span class="build-scope">{{ result.scope }}</span>
    </div>
    <details v-if="build.log.value.length">
      <summary>Log</summary>
      <pre ref="output" tabindex="0">{{ build.log.value.join('\n') }}</pre>
    </details>
  </div>
</template>

<style scoped>
.build-progress {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
  padding: 12px 16px;
  border-top: 1px solid var(--line);
  font-size: var(--text-sm);
  overflow-wrap: anywhere;
}
.build-progress p {
  margin: 0;
}
pre {
  padding: 12px;
  border-radius: var(--radius-md);
  background: var(--sunken);
}
.build-question[open] {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  width: min(680px, calc(100% - 28px));
  gap: 12px;
  padding: 18px;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: var(--surface);
  color: var(--text);
  overflow-wrap: anywhere;
}
.build-question::backdrop {
  background: #080b13a6;
}
.build-question h2 {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  outline: none;
  font-size: var(--text-md);
}
.build-question svg {
  flex-shrink: 0;
  color: var(--accent);
}
.build-question ul {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 230px), 1fr));
  gap: 8px;
  max-height: min(60vh, 480px);
  margin: 0;
  padding: 0;
  overflow-y: auto;
  list-style: none;
}
.build-question li button {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  height: 100%;
  padding: 9px 12px;
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  background: var(--surface);
  text-align: left;
  cursor: pointer;
}
.build-question li button:hover {
  border-color: var(--accent);
}
.build-question li button > span {
  display: grid;
  min-width: 0;
}
.build-question li button > span > span {
  color: var(--muted);
}
.build-answers {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
.build-status {
  display: flex;
  align-items: center;
  gap: 8px;
}
/* One line keeps the card's height while messages change. */
.build-status span,
.build-status strong {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.build-status strong {
  max-width: 45%;
  flex-shrink: 0;
}
.build-status svg {
  flex-shrink: 0;
  color: var(--accent);
}
.build-result {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 12px;
}
.build-scope {
  flex-basis: 100%;
  color: var(--muted);
}
a,
summary {
  color: var(--accent);
  font-weight: 600;
}
a:hover {
  text-decoration: underline;
}
summary {
  width: fit-content;
  cursor: pointer;
}
pre {
  max-height: 200px;
  margin: 8px 0 0;
  overflow: auto;
  white-space: pre-wrap;
}
</style>
