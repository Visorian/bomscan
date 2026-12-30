<script setup lang="ts" vapor>
import { computed } from 'vue'

import type { FeedFinding } from '../../../shared/findings-model.ts'
import CopyPrompt from './CopyPrompt.vue'
import { remediationLabels, SHORT_SHA } from './finding-row.ts'

const { finding } = defineProps<{ readonly finding: FeedFinding }>()

const remediation = computed(() => finding.remediation)
/** A heading per step only when the finding is in more than one place. */
const several = computed(() => remediation.value.steps.length > 1)

function date(value: number): string {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}
</script>

<template>
  <section class="finding-remediation" aria-labelledby="finding-remediation-heading">
    <h3 id="finding-remediation-heading">
      Remediation:
      <span class="remediation-state" :data-state="remediation.state">{{
        remediationLabels[remediation.state]
      }}</span>
    </h3>
    <div
      v-for="(step, index) in remediation.steps"
      :key="step.lockfile ?? 'image'"
      class="remediation-step"
    >
      <p v-if="several" class="remediation-place">
        <code>{{ step.lockfile ?? 'Inventory' }}</code>
        ·
        <span class="remediation-state" :data-state="step.state">{{
          remediationLabels[step.state]
        }}</span>
      </p>
      <p>{{ step.summary }}</p>
      <p v-if="step.branch">
        <a :href="step.branch.url" target="_blank" rel="noopener noreferrer">{{
          step.branch.label
        }}</a>
        at <code>{{ step.branch.commit.slice(0, SHORT_SHA) }}</code>
      </p>
      <div v-if="step.command" class="remediation-code">
        <pre><code>{{ step.command }}</code></pre>
        <CopyPrompt
          label="Copy command"
          :description="`Copy the command for ${step.lockfile ?? 'the inventory'}: ${step.command}`"
          :text="step.command"
        />
      </div>
      <div v-if="step.snippet" class="remediation-code">
        <pre><code>{{ step.snippet }}</code></pre>
        <CopyPrompt
          label="Copy snippet"
          :description="`Copy the package.json snippet for ${step.lockfile ?? 'the inventory'}`"
          :text="step.snippet"
        />
      </div>
      <div v-if="step.chains.length" class="remediation-chains">
        <p :id="`remediation-chains-${index}`">Dependency chains to {{ finding.name }}:</p>
        <ul :aria-labelledby="`remediation-chains-${index}`">
          <li v-for="chain in step.chains" :key="chain.join(' ')">
            <template v-for="(link, at) in chain" :key="at"
              ><template v-if="at > 0"
                ><span aria-hidden="true"> → </span
                ><span class="visually-hidden">, then </span></template
              ><code>{{ link }}</code></template
            >
          </li>
        </ul>
      </div>
      <p class="finding-sub">
        From {{ step.source
        }}<template v-if="step.plannedAt !== null">, planned {{ date(step.plannedAt) }}</template>.
      </p>
    </div>
    <p v-if="remediation.workflow" class="finding-sub">{{ remediation.workflow }}</p>
  </section>
</template>
