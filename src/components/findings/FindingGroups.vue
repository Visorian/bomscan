<script setup lang="ts" vapor>
import { computed, shallowRef, useId } from 'vue'

import type { FeedRepository } from '../../../shared/findings-model.ts'
import { groupFindings } from '../../utils/finding-groups.ts'
import type { FindingGroup } from '../../utils/finding-groups.ts'
import { fillPrompt, findingsPrompt, promptFindings } from '../../utils/finding-prompt.ts'
import { dependencyLabel } from '../../utils/findings-filters.ts'
import { evidenceLabels, evidenceOf, plural, severities } from '../../utils/findings-order.ts'
import { sortGroups, sortKeys } from '../../utils/findings-sort.ts'
import type { FindingsSort } from '../../utils/findings-sort.ts'
import { shortVersion, unreleasedName } from '../../utils/releases.ts'
import AppIcon from '../app/AppIcon.vue'
import CopyPrompt from './CopyPrompt.vue'
import {
  branchName,
  remediationLabels,
  repositoryLabel,
  severityLabels,
  wrapSegments,
} from './finding-row.ts'
import type { FindingRow } from './finding-row.ts'
import FindingsSortButton from './FindingsSort.vue'

const { rows, repositories, sort } = defineProps<{
  readonly rows: readonly FindingRow[]
  readonly repositories: readonly FeedRepository[]
  readonly sort: FindingsSort | null
}>()
const emit = defineEmits<{ open: [row: FindingRow]; sort: [sort: FindingsSort | null] }>()
const ids = useId()

const groups = computed(() =>
  sortGroups(
    groupFindings(
      rows.map((row) => row.finding),
      repositories,
    ),
    sort,
  ),
)
const byKey = computed(() => new Map(rows.map((row) => [row.key, row])))
const byName = computed(() => new Map(repositories.map((entry) => [entry.repository, entry])))
const expanded = shallowRef<ReadonlySet<string>>(new Set())

function toggle(key: string): void {
  const next = new Set(expanded.value)
  if (!next.delete(key)) {
    next.add(key)
  }
  expanded.value = next
}

function open(key: string): void {
  const row = byKey.value.get(key)
  if (row !== undefined) {
    emit('open', row)
  }
}

/** Where the package version occurs, most exposed first. */
function where(group: FindingGroup): string {
  const peer = group.lockfiles.some((place) => place.peer === true)
  if (group.tier === 'image' || group.tier === 'resolved') {
    return `${group.services.join(', ')}${peer ? ', peer dependency' : ''}`
  }
  const [first] = group.lockfiles
  // Unknown scopes share the runtime sort tier, but don't establish runtime use.
  const type =
    first && group.lockfiles.every((place) => place.scope === null) && !peer
      ? 'declared dependency'
      : dependencyLabel({ peer, scope: group.tier })
  if (first === undefined) {
    return type
  }
  const more = group.lockfiles.length > 1 ? ` and ${group.lockfiles.length - 1} more` : ''
  return `${type}, ${first.path}${more}`
}

function breakdown(group: FindingGroup): string {
  return severities
    .filter((level) => group.severities[level] > 0)
    .map((level) => `${group.severities[level]} ${severityLabels[level].toLowerCase()}`)
    .join(', ')
}

/** The upgrade and what it fixes, or why there is none; never a pre-release or a commit. */
function fixLine(group: FindingGroup): { lead: string; version: string | null; rest: string } {
  const { fixes, total, unknown, unreleased, upgrade } = group.fix
  const [only] = unreleased
  if (upgrade === null) {
    if (only !== undefined) {
      const rest =
        unreleased.length === total && unreleased.length === 1
          ? `fixed only at ${unreleasedName(only.version)}`
          : `${unreleased.length} of ${total} fixed only in unreleased versions`
      return { lead: 'No released fix', rest, version: null }
    }
    return unknown > 0
      ? { lead: 'Fix order unknown', rest: `for ${unknown} of ${total}`, version: null }
      : { lead: 'No fix published', rest: '', version: null }
  }
  let rest = `fixes ${fixes} of ${total}`
  if (fixes === total) {
    rest = total === 1 ? 'fixes it' : `fixes all ${total}`
  }
  if (unreleased.length > 0) {
    rest += `; ${unreleased.length} ${unreleased.length === 1 ? 'has' : 'have'} no released fix`
  }
  return { lead: 'Upgrade to', rest, version: upgrade }
}

/** The advisories no release fixes yet, such as "GO-2026-5932, fixed only at commit 2f1f834". */
function unreleasedNote(group: FindingGroup): string | null {
  const { unreleased, upgrade } = group.fix
  if (unreleased.length === 0 || (upgrade === null && group.fix.total === 1)) {
    return null
  }
  const named = unreleased
    .map((entry) => `${entry.advisory}, fixed only at ${unreleasedName(entry.version)}`)
    .join('; ')
  return `${plural(unreleased.length, 'advisory', 'advisories')} ${unreleased.length === 1 ? 'has' : 'have'} no released fix: ${named}.`
}

function fixedText(key: string): string {
  const fix = byKey.value.get(key)?.fixedIn
  if (fix?.state === 'available') {
    return `Fixed in ${shortVersion(fix.version)}`
  }
  if (fix?.state === 'unreleased') {
    return `Fixed only at ${unreleasedName(fix.version)}`
  }
  return fix?.state === 'unknown' ? 'Fix order unknown' : 'No fix published'
}

function dropped(group: FindingGroup): string | null {
  const fixed = group.findings.every((finding) => finding.branch?.state === 'fixed')
  return fixed ? `Already dropped on ${branchName(byName.value.get(group.repository))}` : null
}

function prompt(group: FindingGroup): string {
  return fillPrompt(findingsPrompt, {
    findings: promptFindings(group.findings, repositories),
    scope: `the ${plural(group.findings.length, 'advisory', 'advisories')} of ${group.name} ${group.version} in ${group.repository}`,
  })
}
</script>

<template>
  <div class="groups">
    <div class="groups-head" role="group" aria-label="Sort package versions">
      <FindingsSortButton
        v-for="column in sortKeys.groups"
        :key="column"
        :column="column"
        :label="column === 'fix' ? 'Fix' : null"
        :sort="sort"
        @sort="emit('sort', $event)"
      />
    </div>
    <ul class="groups-list" aria-label="Findings by package version">
      <li
        v-for="(group, position) in groups"
        :key="group.key"
        class="group"
        :data-severity="group.severity"
        :data-open="expanded.has(group.key)"
      >
        <button
          type="button"
          class="group-head"
          :aria-expanded="expanded.has(group.key)"
          :aria-controls="`${ids}-${position}`"
          @click="toggle(group.key)"
        >
          <span class="group-package">
            <span class="group-name"
              ><template v-for="(part, index) in wrapSegments(group.name)" :key="index"
                ><wbr v-if="index > 0" />{{ part }}</template
              ></span
            >
            <span class="group-version" :title="group.version">{{
              shortVersion(group.version)
            }}</span>
            <span class="group-ecosystem">{{ group.ecosystem || 'Unknown ecosystem' }}</span>
          </span>
          <span class="group-where">
            <b>{{ evidenceLabels[evidenceOf(group.tier)] }}</b>
            <span>{{ where(group) }}</span>
          </span>
          <span class="group-advisories">
            <span class="severity-tag" :data-severity="group.severity">{{
              severityLabels[group.severity]
            }}</span>
            <span class="group-breakdown"
              ><b>{{ plural(group.findings.length, 'advisory', 'advisories') }}</b
              ><span class="group-levels">{{ breakdown(group) }}</span></span
            >
          </span>
          <span class="group-fix" :data-fix="fixLine(group).version === null ? 'none' : 'upgrade'">
            <span class="group-fix-lead"
              >{{ fixLine(group).lead }}&#32;<b
                v-if="fixLine(group).version"
                :title="fixLine(group).version ?? undefined"
                >{{ shortVersion(fixLine(group).version ?? '') }}</b
              ></span
            >
            <span class="group-fix-rest"
              >{{ fixLine(group).rest
              }}<template v-if="dropped(group)"
                >{{ fixLine(group).rest ? '. ' : '' }}{{ dropped(group) }}</template
              ></span
            >
          </span>
          <span class="group-repository"
            >{{ repositoryLabel(group.repository)
            }}<span class="group-repository-where">
              · <b>{{ evidenceLabels[evidenceOf(group.tier)] }}</b> · {{ where(group) }}</span
            ></span
          >
          <AppIcon name="chevron" class="group-chevron" />
        </button>
        <div v-if="expanded.has(group.key)" :id="`${ids}-${position}`" class="group-body">
          <div class="group-actions">
            <p>
              <template v-if="group.tier === 'resolved'"
                >This scan does not confirm that the package ships in an image.
              </template>
              {{ remediationLabels[group.remediation] }}.
              <template v-if="group.ignored">CI ignores {{ group.ignored }} of them.</template>
              <template v-if="unreleasedNote(group)">{{ unreleasedNote(group) }}</template>
            </p>
            <CopyPrompt
              label="Copy prompt"
              :description="`Copy the investigation prompt for ${group.name} ${group.version} in ${group.repository}`"
              :text="prompt(group)"
            />
          </div>
          <ul class="advisories" :aria-label="`Advisories of ${group.name} ${group.version}`">
            <li v-for="finding in group.findings" :key="finding.key">
              <button
                type="button"
                class="advisory"
                :data-ignored="finding.ignored !== null"
                @click="open(finding.key)"
              >
                <span class="severity-tag" :data-severity="finding.severity">{{
                  severityLabels[finding.severity]
                }}</span>
                <span class="advisory-id"
                  ><code>{{ finding.advisory }}</code
                  ><span v-if="finding.cves.length" class="advisory-cves">{{
                    finding.cves.join(', ')
                  }}</span></span
                >
                <span class="advisory-summary">{{
                  finding.summary || 'No summary published.'
                }}</span>
                <span class="advisory-fix">
                  {{ fixedText(finding.key) }}
                  <span v-if="finding.ignored" class="advisory-ignored">Ignored in CI</span>
                </span>
                <AppIcon name="chevron" class="advisory-chevron" />
              </button>
            </li>
          </ul>
        </div>
      </li>
    </ul>
  </div>
</template>
