<script setup lang="ts" vapor>
import { computed, onMounted, ref, useTemplateRef, watch } from 'vue'

import { retryKey } from '../../../shared/browser-engine.ts'
import type { GuestNetwork, GuestProgress } from '../../../shared/browser-engine.ts'
import {
  canRunLinux,
  direct,
  modeOpen,
  mode,
  modeName,
  modeNames,
  modeSummary,
  guest,
  tailnet,
  routeUnavailable,
} from '../../composables/engine.ts'
import { activate, disconnect, localRelay, testRelay } from '../../composables/relay.ts'
import AppIcon from './AppIcon.vue'

const dialog = useTemplateRef<HTMLDialogElement>('dialog')
const proposed = new URLSearchParams(location.search).get('wisp')
const choice = ref<keyof typeof modeNames>(proposed ? 'relay' : 'direct')
const starting = ref(false)
const exit = ref('')
const waitingForNode = computed(
  () => starting.value && choice.value === 'tailscale' && tailnet.value?.state === 'choose',
)
const availableExit = computed(
  () =>
    tailnet.value?.state === 'choose' &&
    tailnet.value.nodes.some((node) => !node.offline && node.address === exit.value),
)
const phone = navigator.maxTouchPoints > 0 && matchMedia('(pointer:coarse)').matches
const address = ref(proposed || (phone ? '' : localRelay))
const origin = location.origin
const command = `bun bomscan-proxy.js --origin ${location.origin}`
const copied = ref(false)
const warning = ref('')
const step = ref('')
const detail = ref('')
const log = ref<string[]>([])
const verified = ref(false)
const busy = ref(false)
let check: AbortController | undefined

function close(): void {
  check?.abort()
  modeOpen.value = false
  dialog.value?.close()
}

watch(
  modeOpen,
  (show) => {
    if (show && !dialog.value?.open) {
      if (!busy.value) {
        choice.value = direct.value && proposed ? 'relay' : mode.value
      }
      dialog.value?.showModal()
    }
  },
  { flush: 'post' },
)

watch([address, choice], () => {
  warning.value = ''
  verified.value = false
})

const progress: Omit<GuestProgress, 'signal'> = {
  tailnet: (view) => {
    tailnet.value = view
  },
  step: (text) => {
    step.value = text
    detail.value = ''
  },
  detail: (text) => {
    detail.value = text
  },
  log: (text) => {
    log.value = [...log.value.slice(-149), text]
  },
  warn: (text) => {
    warning.value = text
    modeOpen.value = true
  },
  fail: (text) => {
    warning.value = text
    modeOpen.value = true
  },
}

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(command)
    copied.value = true
  } catch {
    warning.value = 'Select the command and copy it manually.'
  }
}

async function connect(start: boolean, resume = false): Promise<void> {
  if (busy.value || !canRunLinux) {
    return
  }
  warning.value = ''
  verified.value = false
  busy.value = true
  check = new AbortController()
  log.value = []
  exit.value = ''
  tailnet.value = undefined
  try {
    let network: GuestNetwork
    if (choice.value === 'relay') {
      progress.step('Testing the relay connection…')
      const endpoint = await testRelay(address.value, check.signal)
      verified.value = true
      if (!start) {
        return
      }
      network = { kind: 'relay', endpoint }
    } else if (choice.value === 'tailscale') {
      network = { kind: 'tailscale' }
    } else {
      return
    }
    starting.value = true
    progress.step('Loading the Linux engine…')
    await activate(network, { ...progress, signal: check.signal }, resume)
    if (!warning.value) {
      close()
    }
  } catch (error) {
    tailnet.value = undefined
    if (!check.signal.aborted) {
      warning.value = error instanceof Error ? error.message : 'Could not start the Linux engine.'
    }
  } finally {
    busy.value = false
    starting.value = false
    step.value = ''
  }
}

async function stop(): Promise<void> {
  if (busy.value) {
    return
  }
  busy.value = true
  progress.step('Saving scans and stopping Linux…')
  try {
    await disconnect()
    verified.value = false
    log.value = []
    warning.value = ''
    close()
  } catch (error) {
    warning.value = error instanceof Error ? error.message : 'Could not stop the engine.'
  } finally {
    busy.value = false
    step.value = ''
  }
}

function useExit(): void {
  if (tailnet.value?.state === 'choose' && availableExit.value) {
    tailnet.value.choose(exit.value)
  }
}

function cancel(): void {
  if (starting.value && (!tailnet.value || 'node' in tailnet.value)) {
    location.reload()
    return
  }
  close()
}

onMounted(() => {
  if (!canRunLinux) {
    return
  }
  const resume = sessionStorage.getItem(retryKey)
  if (resume) {
    sessionStorage.removeItem(retryKey)
    if (resume === 'tailscale') {
      choice.value = 'tailscale'
    } else {
      choice.value = 'relay'
      address.value = resume
    }
    modeOpen.value = true
    void connect(true, true)
  }
})
</script>
<template>
  <dialog
    ref="dialog"
    class="relay-dialog"
    aria-labelledby="relay-title"
    @cancel.prevent="cancel"
    @close="modeOpen = false"
  >
    <div class="relay-head">
      <AppIcon name="engine" />
      <h2 id="relay-title">Scan mode</h2>
      <button type="button" class="button" aria-label="Close" @click="cancel">
        <AppIcon name="close" />
      </button>
    </div>
    <div class="relay-body">
      <div class="active-mode" :class="{ offline: routeUnavailable }">
        <strong>{{ modeName }} {{ routeUnavailable ? 'disconnected' : 'active' }}</strong>
        <p>{{ modeSummary }}</p>
      </div>
      <template v-if="direct && !starting">
        <div class="mode-options" role="group" aria-label="Choose scan mode">
          <button
            v-for="(label, name) in modeNames"
            :key="name"
            type="button"
            class="button"
            :aria-pressed="choice === name"
            :disabled="busy"
            @click="choice = name"
          >
            {{ label }}
          </button>
        </div>
        <p v-if="choice === 'direct'">
          This tab reads files locally and contacts GitHub and OSV directly. To build from
          Dockerfiles or pull registry images, choose Tailscale or the Bomscan relay. Both run Linux
          in this tab.
        </p>
        <div v-else-if="choice === 'tailscale'" class="relay-instructions">
          <h3>Use an existing exit node</h3>
          <p>
            Sign in to Tailscale, then choose an
            <a
              href="https://tailscale.com/docs/features/exit-nodes"
              target="_blank"
              rel="noopener noreferrer"
              >approved exit node</a
            >
            for Dockerfile builds and registry pulls. No local helper is needed.
          </p>
          <p>
            Linux joins your tailnet as a temporary device. Its builds can reach devices your policy
            allows. Only run Dockerfiles you trust.
          </p>
        </div>
        <template v-else>
          <p>
            Route Linux downloads through a trusted computer. The relay limits Dockerfile builds and
            registry pulls to approved destinations.
          </p>
          <div v-if="!phone" class="relay-instructions">
            <h3>1. Run the relay on this computer</h3>
            <p>
              <a download href="./bomscan-proxy.js">Download the relay</a>, then run this command
              with Bun in your downloads folder. Leave the terminal open.
            </p>
            <div class="relay-command">
              <code>{{ command }}</code>
              <button type="button" class="button" @click="copy">
                {{ copied ? 'Copied' : 'Copy' }}
              </button>
            </div>
          </div>
          <p v-else>
            Use a trusted computer running the relay. The relay must allow {{ origin }} and be
            reachable from this device over a secure WebSocket.
          </p>
          <div>
            <label for="relay-address">{{
              phone ? 'Secure relay address' : '2. Connect this browser'
            }}</label>
            <div class="relay-input">
              <input
                id="relay-address"
                v-model="address"
                :disabled="busy"
                aria-label="Relay address"
                placeholder="wss://…"
                autocapitalize="off"
                autocomplete="off"
                spellcheck="false"
              />
              <button
                class="button"
                type="button"
                :disabled="busy || !address.trim()"
                @click="connect(false)"
              >
                Test relay
              </button>
            </div>
            <p v-if="verified" class="relay-ok" role="status">
              Relay reachable. Ready to start Linux.
            </p>
            <p v-else-if="proposed && address === proposed">
              This link supplied a relay address. Check that you trust it before connecting.
            </p>
          </div>
        </template>
        <p v-if="choice !== 'direct'" class="relay-hint">
          The first start may reload this tab and take a few minutes. Save edits first. Your public
          repository list carries over. Linux keeps its own scan history and credentials.
        </p>
      </template>
      <template v-if="starting && tailnet">
        <p v-if="tailnet.state === 'waiting'" role="status">{{ tailnet.message }}</p>
        <p v-else-if="tailnet.state === 'unavailable'" role="status">
          Waiting for exit node {{ tailnet.node }}. Linux downloads are blocked until it connects.
        </p>
        <div v-else-if="tailnet.state === 'login'" class="relay-instructions">
          <h3>Authorize this browser</h3>
          <p>
            Open Tailscale in a new tab and approve the temporary bomscan device. Return here to
            choose your exit node.
          </p>
          <a
            class="button button-primary"
            :href="tailnet.url"
            target="_blank"
            rel="noopener noreferrer"
            >Sign in to Tailscale</a
          >
        </div>
        <div v-else-if="tailnet.state === 'choose'" class="relay-instructions">
          <template v-if="tailnet.nodes.length">
            <label for="exit-node">Exit node</label>
            <select id="exit-node" v-model="exit" class="input">
              <option value="" disabled>Choose an exit node</option>
              <option
                v-for="node in tailnet.nodes"
                :key="node.address"
                :value="node.address"
                :disabled="node.offline"
              >
                {{ node.name }} · {{ node.address }}{{ node.offline ? ' (offline)' : '' }}
              </option>
            </select>
          </template>
          <p v-else>
            No exit nodes are available.
            <a
              href="https://tailscale.com/docs/features/exit-nodes"
              target="_blank"
              rel="noopener noreferrer"
              >Set up an exit node</a
            >
            and allow this device to use it. The list updates automatically.
          </p>
        </div>
      </template>
      <template v-if="!direct">
        <p v-if="guest?.network.kind === 'relay'">
          Linux connects through <strong>{{ guest.network.endpoint }}</strong>. Keep this relay
          running. Only approved destinations are available.
        </p>
        <p v-else-if="tailnet && 'node' in tailnet">
          Exit node <strong>{{ tailnet.node }}</strong>.
          {{
            routeUnavailable
              ? 'Waiting for the exit node to reconnect. No traffic is sent to the Bomscan relay.'
              : 'Tailnet access rules apply to all builds in this tab.'
          }}
        </p>
        <p class="relay-hint">
          Switch to Direct to stop Linux and return to your browser scans. You can then choose a
          different connection.
        </p>
      </template>
      <p
        v-if="busy && (!starting || !tailnet || tailnet.state === 'connected')"
        role="status"
        class="relay-step"
      >
        <AppIcon name="refresh" class="spinning" />{{ step }} {{ detail }}
      </p>
      <details v-if="log.length" open>
        <summary>Details</summary>
        <pre>{{ log.join('\n') }}</pre>
      </details>
    </div>
    <div class="relay-actions">
      <p v-if="warning" class="error" role="alert">{{ warning }}</p>
      <button type="button" class="button" :disabled="busy && !direct" @click="cancel">
        {{ starting ? 'Cancel setup' : 'Close' }}
      </button>
      <button
        v-if="direct && !starting && choice !== 'direct'"
        type="button"
        class="button button-primary"
        :disabled="busy || (choice === 'relay' && !address.trim())"
        @click="connect(true)"
      >
        {{ choice === 'tailscale' ? 'Connect to Tailscale' : 'Start Linux engine' }}
      </button>
      <button
        v-else-if="waitingForNode"
        type="button"
        class="button button-primary"
        :disabled="!availableExit"
        @click="useExit"
      >
        Use exit node
      </button>
      <button
        v-else-if="!direct"
        type="button"
        class="button button-primary"
        :disabled="busy"
        @click="stop"
      >
        Switch to Direct
      </button>
    </div>
  </dialog>
</template>
<style scoped>
.relay-dialog {
  width: min(548px, calc(100vw - 28px));
  max-width: none;
  max-height: calc(100dvh - 40px);
  padding: 0;
  border: 1px solid var(--line-strong);
  border-radius: 14px;
  background: var(--surface);
  color: var(--text);
  box-shadow: 0 24px 70px #0005;
  overflow-wrap: anywhere;
}
.relay-dialog[open] {
  display: grid;
  grid-template-rows: auto minmax(0, 1fr) auto;
  grid-template-columns: minmax(0, 1fr);
}
.active-mode strong {
  color: var(--ready);
}
.active-mode.offline strong {
  color: var(--warning);
}
.mode-options {
  display: grid;
  grid-template-columns: 0.8fr 1fr 1.2fr;
  border: 1px solid var(--line-strong);
  border-radius: 9px;
  padding: 3px;
  gap: 3px;
  background: var(--sunken);
}
.mode-options .button {
  background: transparent;
  border-color: transparent;
  height: auto;
  min-height: 36px;
  padding: 6px 4px;
  color: var(--muted);
  white-space: normal;
}
.mode-options .button[aria-pressed='true'] {
  border-color: var(--accent);
  background: var(--surface);
  color: var(--text);
}
.relay-instructions p + p,
.relay-instructions .button-primary {
  margin-top: 12px;
}
.relay-instructions select {
  width: 100%;
}
.relay-dialog::backdrop {
  background: #080b13a6;
}
.relay-head,
.relay-actions,
.relay-command,
.relay-input,
.relay-step {
  display: flex;
  align-items: center;
  gap: 10px;
}
.relay-head,
.relay-actions {
  padding: 16px 22px;
}
.relay-head {
  padding-bottom: 0;
}
.relay-head > svg {
  color: var(--accent);
  width: 22px;
  height: 22px;
}
.relay-head h2 {
  flex: 1;
  font-size: 1.16rem;
  margin: 0;
}
.relay-head button {
  padding: 6px;
  border-color: transparent;
  background: transparent;
}
.relay-body {
  overflow: auto;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 18px;
  padding: 12px 22px 22px;
  line-height: 1.52;
}
.relay-body p,
.relay-body h3 {
  margin: 0;
}
.relay-body h3,
.relay-body label {
  display: block;
  color: var(--text);
  font-size: var(--text-md);
  font-weight: 650;
  margin-bottom: 6px;
}
.relay-body p {
  color: var(--muted);
}
.relay-body a:not(.button) {
  font-weight: 600;
  color: var(--accent);
  text-decoration: underline;
}
.relay-actions .error {
  margin: 0;
  flex-basis: 100%;
  max-height: 20dvh;
  overflow: auto;
  color: var(--danger);
}
.relay-body .relay-ok {
  color: var(--ready);
}
.relay-body .relay-step {
  color: var(--text);
}
.relay-step svg {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
}
.relay-input input {
  flex: 1;
  min-width: 0;
  width: 100%;
  height: 38px;
  border: 1px solid var(--line-strong);
  border-radius: 7px;
  padding: 0 10px;
  background: var(--sunken);
  color: var(--text);
  font: inherit;
}
.relay-input + p {
  margin-top: 7px;
  font-size: var(--text-sm);
}
.relay-command,
pre {
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: var(--sunken);
  margin: 10px 0 0;
}
.relay-command code {
  flex: 1;
  min-width: 0;
  font-size: var(--text-sm);
  white-space: pre-wrap;
}
pre {
  max-height: 160px;
  overflow: auto;
  white-space: pre-wrap;
}
.relay-hint {
  font-size: var(--text-sm);
}
.relay-actions {
  border-top: 1px solid var(--line);
  justify-content: flex-end;
  flex-wrap: wrap;
}
@media (max-width: 500px) {
  .relay-head,
  .relay-actions,
  .relay-body {
    padding-inline: 16px;
  }
  .relay-input input {
    font-size: 16px;
  }
  .relay-command {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
  }
  .relay-command button {
    justify-self: end;
  }
}
</style>
