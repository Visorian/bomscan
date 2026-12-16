<script setup lang="ts" vapor>
import { computed, ref, useId, useTemplateRef } from 'vue'

import { publicRepositoryNames } from '../../../shared/settings-model.ts'
import { direct } from '../../composables/engine.ts'
import { repositoryIssues } from '../../composables/use-findings.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import { localProblem } from '../../utils/github-limit.ts'
import AppIcon from '../app/AppIcon.vue'

const { login } = defineProps<{ readonly login: string | undefined }>()
const { busy, errors, feedback, savePublic, settings } = useSettingsSession()
const names = computed(() => settings.value?.selection.publicRepositories ?? [])
const token = computed(
  () => settings.value?.github.auth === 'token' && settings.value.github.hasPersonalAccessToken,
)
const input = useTemplateRef<HTMLInputElement>('input')
const id = useId()
const draft = ref('')
const whitespace = /\s+/u

function resetMessage(): void {
  errors.public = ''
  feedback.public = ''
}

// Single-line inputs strip line breaks. Preserve each repository when pasting a list.
function paste(event: ClipboardEvent): void {
  const text = event.clipboardData?.getData('text')?.trim()
  if (text && text.includes('\n')) {
    event.preventDefault()
    resetMessage()
    draft.value = text.split(whitespace).join(' ')
  }
}

async function add(): Promise<void> {
  if (!draft.value.trim() || busy.value) {
    return
  }
  resetMessage()
  let additions: string[]
  try {
    additions = publicRepositoryNames(draft.value.trim().split(whitespace)).filter(
      (name) => !names.value.includes(name),
    )
  } catch {
    errors.public = 'Enter owner/repository or a GitHub repository URL.'
    return
  }
  if (additions.length === 0) {
    errors.public = 'Already on the public repository list.'
    return
  }
  await savePublic([...names.value, ...additions])
  if (!errors.public) {
    draft.value = ''
    feedback.public =
      additions.length === 1 ? `Added ${additions[0]}.` : `Added ${additions.length} repositories.`
  }
  input.value?.focus()
}

async function remove(name: string): Promise<void> {
  await savePublic(names.value.filter((entry) => entry !== name))
  if (!errors.public) {
    feedback.public = `Removed ${name}.`
  }
}
</script>

<template>
  <section id="settings-repositories" class="settings-section" :aria-labelledby="id" tabindex="-1">
    <div class="settings-section-heading">
      <h2 :id="id">Repositories</h2>
      <p v-if="login">
        Public scans use <strong>@{{ login }}</strong> for GitHub API requests.
        <a href="#settings-github">Manage GitHub access</a>
      </p>
      <p v-else-if="token">
        Public scans use your <strong>personal access token (PAT)</strong
        >{{ direct ? ' in this tab' : '' }}.
        <a href="#settings-github">Manage GitHub access</a>
      </p>
      <p v-else>
        Public scans use anonymous access.
        <a href="#settings-github">{{ direct ? 'Add a PAT' : 'Sign in or add a PAT' }}</a> for a
        higher GitHub API limit.
      </p>
      <p v-if="direct">
        Scans npm, pnpm and Bun lockfiles and Go modules. Package names and versions go to OSV for
        matching. Results stay in this browser.
      </p>
    </div>
    <form @submit.prevent="add">
      <fieldset class="settings-fields" :disabled="busy !== null">
        <div class="settings-field">
          <label :for="`${id}-name`">Public GitHub repository</label>
          <div class="public-entry">
            <input
              :id="`${id}-name`"
              ref="input"
              v-model="draft"
              placeholder="owner/repo or URL"
              spellcheck="false"
              autocomplete="off"
              autocapitalize="off"
              @input="resetMessage"
              @paste="paste"
            />
            <button type="submit" class="button button-primary" :disabled="!draft.trim()">
              <AppIcon name="add" />Add
            </button>
          </div>
          <p v-if="errors.public" role="alert" class="error">{{ localProblem(errors.public) }}</p>
          <p v-else-if="busy === 'public' || feedback.public" role="status" class="settings-help">
            {{
              busy === 'public'
                ? draft
                  ? 'Checking GitHub…'
                  : 'Updating repositories…'
                : feedback.public
            }}
          </p>
        </div>
        <ul v-if="names.length" class="public-list" aria-label="Public repositories">
          <li v-for="name in names" :key="name">
            <AppIcon name="repository" />
            <span
              >{{ name.split('/')[0] }}/<strong>{{ name.split('/')[1] }}</strong>
              <span v-if="repositoryIssues.has(name)" class="public-issue">{{
                repositoryIssues.get(name)
              }}</span>
            </span>
            <button type="button" :aria-label="`Remove ${name}`" @click="remove(name)">
              Remove
            </button>
          </li>
        </ul>
        <p v-if="names.length" class="settings-help">
          In <a href="#findings">Findings</a>, choose <strong>Scan</strong> beside a new repository
          to check its lockfiles. For Dockerfiles, open
          <a href="#settings-computed">Computed SBOMs</a>.
        </p>
      </fieldset>
    </form>
  </section>
</template>

<style scoped>
.public-entry {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 8px;
}
.public-entry .button {
  height: auto;
  padding-inline: 10px;
}
.settings-field p {
  margin: 3px 0 0;
  font-size: var(--text-sm);
  font-weight: 400;
}
.public-list {
  padding: 0;
  margin: 0;
  list-style: none;
  border-block: 1px solid var(--line);
}
.public-list li {
  display: grid;
  grid-template-columns: 16px minmax(0, 1fr) auto;
  align-items: center;
  gap: 10px;
  padding-block: 6px;
  color: var(--muted);
}
.public-list li + li {
  border-top: 1px solid var(--line);
}
.public-issue {
  display: block;
  color: var(--warning);
  font-size: var(--text-sm);
}
.public-list strong {
  color: var(--text);
}
.public-list button {
  min-height: 36px;
  padding: 0 6px;
  border: 0;
  border-radius: var(--radius-md);
  background: none;
  color: var(--muted);
  font-size: var(--text-sm);
  font-weight: 600;
}
.public-list button:hover {
  color: var(--danger);
  background: var(--raised);
}
</style>
