<script setup lang="ts" vapor>
import { computed } from 'vue'

import type { LockfileCoverage } from '../../../server/lockfile-coverage.ts'
import { localProblem } from '../../utils/github-limit.ts'

const { coverage, repository = null } = defineProps<{
  readonly coverage: LockfileCoverage
  /** Names the repository in front of the summary, where the page doesn't already. */
  readonly repository?: string | null
}>()
const problems = computed(() => coverage.lockfiles.filter((lockfile) => lockfile.state !== 'read'))
const ENDS_SENTENCE = /[.!?]$/u

/** A reason as a sentence, whether or not it ends with a full stop. */
function sentence(reason: string | null): string {
  const text = localProblem(reason ?? '').trim()
  return ENDS_SENTENCE.test(text) ? text : `${text}.`
}
</script>

<template>
  <div class="lockfile-coverage">
    <p>
      <template v-if="repository">{{ repository }}: </template>
      <template v-if="coverage.problem">
        {{ sentence(coverage.problem) }}
        <template v-if="coverage.collected">Showing previously read lockfiles.</template>
      </template>
      <template v-else-if="!coverage.collected">
        Its lockfiles haven't been read yet, so what this repository declares is unknown.
      </template>
      <template v-else>The lockfile inventory is incomplete, so these are unknown:</template>
    </p>
    <ul v-if="problems.length || coverage.treeProblem">
      <li v-if="coverage.treeProblem">{{ localProblem(coverage.treeProblem) }}</li>
      <li v-for="lockfile in problems" :key="lockfile.path">
        <code>{{ lockfile.path }}</code
        >{{ lockfile.state === 'unsupported' ? ' is not supported' : " couldn't be read" }}
        {{ lockfile.kept ? 'and an earlier version is used' : 'and its packages are unknown' }}:
        {{ sentence(lockfile.problem) }}
      </li>
    </ul>
  </div>
</template>

<style scoped>
.lockfile-coverage {
  max-width: 90ch;
  margin: 12px 0;
  color: var(--muted);
  font-size: var(--text-md);
}
.lockfile-coverage p {
  margin: 0;
}
.lockfile-coverage ul {
  margin: 4px 0 0;
  padding-left: 18px;
}
.lockfile-coverage code {
  overflow-wrap: anywhere;
}
</style>
