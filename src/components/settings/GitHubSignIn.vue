<script setup lang="ts" vapor>
import { onMounted, onScopeDispose, ref, shallowRef } from 'vue'

import { boolean, fields, number, optional, string } from '../../../shared/json.ts'
import { apiRequest } from '../../composables/api-request.ts'
import CopyPrompt from '../findings/CopyPrompt.vue'

const { browser, login, tokenConfigured } = defineProps<{
  readonly browser: boolean
  readonly tokenConfigured: boolean
  readonly login: string | undefined
}>()
const emit = defineEmits<{ changed: [] }>()
const endpoint = '/api/github/device'
const configured = ref(false)
const switchAccount = ref(false)
const clientId = ref('')
const error = ref('')
const busy = ref(true)
const code = shallowRef<{ userCode: string; expiresAt: number } | null>(null)
const time = new Intl.DateTimeFormat(undefined, { timeStyle: 'short' })
const second = 1000
let timer: ReturnType<typeof setTimeout> | undefined
const controller = new AbortController()

function schedule(interval: number): void {
  timer = setTimeout(() => {
    void request('poll')
  }, interval * second)
}

async function request(action: 'start' | 'poll' | 'logout' | 'status'): Promise<void> {
  clearTimeout(timer)
  busy.value = true
  error.value = ''
  const { signal } = controller
  try {
    const data = fields(
      await apiRequest(
        endpoint,
        action === 'status'
          ? { signal }
          : {
              body:
                action === 'start' && !configured.value
                  ? { action, clientId: clientId.value.trim() }
                  : { action },
              method: 'POST',
              signal,
            },
      ),
    )
    if (signal.aborted) {
      return
    }
    if (action === 'start') {
      code.value = {
        userCode: string(data.get('userCode')),
        expiresAt: number(data.get('expiresAt')),
      }
      schedule(number(data.get('interval')))
    } else if (action === 'poll' && !optional(data.get('login'), string)) {
      schedule(number(data.get('interval')))
    } else {
      code.value = null
      if (action === 'status') {
        configured.value = boolean(data.get('configured'))
        if (optional(data.get('login'), string) !== (login ?? null)) {
          emit('changed')
        }
      } else {
        switchAccount.value = false
        emit('changed')
      }
    }
  } catch (error_) {
    code.value = null
    error.value = error_ instanceof Error ? error_.message : 'Could not reach GitHub.'
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  void request('status')
})
onScopeDispose(() => {
  controller.abort()
  clearTimeout(timer)
})
</script>

<template>
  <section
    id="settings-github"
    class="settings-section"
    aria-labelledby="github-access-heading"
    tabindex="-1"
  >
    <div class="settings-section-heading">
      <h2 id="github-access-heading">GitHub access</h2>
      <p role="status">
        Public scans currently use
        <strong v-if="login">@{{ login }}</strong>
        <strong v-else-if="tokenConfigured">your saved personal access token</strong>
        <strong v-else>anonymous access</strong>.
        <template v-if="login && tokenConfigured"
          >Signing out switches back to your saved token.</template
        >
      </p>
    </div>
    <dl class="access-options">
      <div>
        <dt>Public access</dt>
        <dd>
          Scan lockfiles and opt into Dockerfile builds without an account. GitHub allows 60 API
          requests per hour per IP address. Public entries skip Actions artifacts.
        </dd>
      </div>
      <div>
        <dt>GitHub sign-in</dt>
        <dd>
          Uses your account's quota for public scans, usually 5,000 requests per hour. This session
          takes priority over a saved token.
        </dd>
      </div>
      <div>
        <dt>Personal access token (PAT)</dt>
        <dd>
          Shares the account quota with sign-in and stays saved between sessions. With permission,
          it can read private code and Actions SBOMs under Connected repositories.
        </dd>
      </div>
    </dl>
    <div v-if="login" class="github-actions">
      <button class="button" type="button" :disabled="busy" @click="request('logout')">
        Sign out
      </button>
      <a href="#findings">Return to Findings</a>
    </div>
    <div v-else-if="code" class="settings-fields" role="status">
      <p class="settings-help">
        Enter this code on GitHub by {{ time.format(code.expiresAt) }}. Return here after approving
        access.
      </p>
      <div class="github-actions">
        <code class="device-code">{{ code.userCode }}</code>
        <CopyPrompt label="Copy code" description="Copy GitHub code" :text="code.userCode" />
      </div>
      <div class="github-actions">
        <a
          class="button button-primary"
          href="https://github.com/login/device"
          target="_blank"
          rel="noopener noreferrer"
          >Open GitHub ↗</a
        >
        <button class="text-button" type="button" :disabled="busy" @click="request('logout')">
          Cancel
        </button>
      </div>
      <p class="settings-help">Waiting for approval…</p>
    </div>
    <div v-else-if="tokenConfigured && !switchAccount" class="github-actions">
      <a href="#findings">Return to Findings</a>
      <button type="button" class="text-button" @click="switchAccount = true">
        Use another account
      </button>
    </div>
    <form v-else class="settings-fields" @submit.prevent="request('start')">
      <label v-if="!configured && !busy" class="settings-field settings-narrow">
        <span>OAuth app client ID</span>
        <input v-model="clientId" required autocomplete="off" spellcheck="false" />
        <span class="settings-help"
          >This installation needs a public client ID from a GitHub OAuth app with device flow
          enabled.</span
        >
      </label>
      <div class="github-actions">
        <button
          class="button button-primary"
          type="submit"
          :disabled="busy || !(configured || clientId.trim())"
        >
          {{ busy ? 'Connecting…' : 'Sign in to GitHub' }}
        </button>
        <button
          v-if="tokenConfigured"
          type="button"
          class="text-button"
          :disabled="busy"
          @click="switchAccount = false"
        >
          Cancel
        </button>
      </div>
    </form>
    <p v-if="error" class="settings-feedback error" role="alert">{{ error }}</p>
    <p v-if="!tokenConfigured || switchAccount || login" class="settings-feedback">
      Sign-in lasts until you sign out, the token expires or
      {{ browser ? 'the browser VM stops' : 'the server stops' }}.
    </p>
  </section>
</template>

<style scoped>
@import '../../styles/media.css';
.access-options {
  margin: 0 0 20px;
  border-block: 1px solid var(--line);
}
.access-options div {
  display: grid;
  grid-template-columns: 30% minmax(0, 1fr);
  gap: 16px;
  padding-block: 12px;
}
.access-options div + div {
  border-top: 1px solid var(--line);
}
.access-options dt {
  font-weight: 600;
}
.access-options dd {
  margin: 0;
  color: var(--muted);
  line-height: 1.5;
}
@media (--phone) {
  .access-options div {
    grid-template-columns: minmax(0, 1fr);
    gap: 4px;
  }
}
</style>
