<script setup lang="ts" vapor>
import { direct, canRunLinux, buildRunning, modeOpen } from '../../composables/engine.ts'
import { useSettingsSession } from '../../composables/use-settings.ts'
import GitHubSignIn from './GitHubSignIn.vue'
import SecretField from './SecretField.vue'
import SettingsSection from './SettingsSection.vue'

const { browser, connected, login } = defineProps<{
  readonly browser: boolean
  readonly connected: boolean
  readonly login: string | undefined
}>()
const emit = defineEmits<{ changed: [] }>()
const { busy, errors, feedback, github, githubDirty, saveGithub, settings } = useSettingsSession()

function useCurrentAddress(): void {
  github.callbackUrl = `${location.origin}/api/github/callback`
}
</script>

<template>
  <SettingsSection
    v-if="direct"
    anchor="settings-github"
    title="GitHub access"
    :dirty="githubDirty"
    :busy="busy !== null"
    :error="errors.github"
    :feedback="feedback.github"
    :save-label="busy === 'github' ? 'Checking access…' : 'Apply to this tab'"
    @save="saveGithub"
  >
    <template #description>
      Use a personal access token (PAT) to raise the GitHub API limit for lockfile scans. Direct
      browser builds always use public access.
    </template>
    <SecretField
      v-model="github.personalAccessToken"
      v-model:remove="github.removePersonalAccessToken"
      label="Personal access token"
      :saved="settings?.github.hasPersonalAccessToken === true"
    />
    <p class="settings-help">
      Use a token with public read access. It goes directly to GitHub and stays in memory until you
      reload or close this tab.
    </p>
    <p v-if="canRunLinux" class="settings-help">
      For GitHub sign-in, private repositories or published Actions artifacts,
      <button type="button" class="text-button" :disabled="buildRunning" @click="modeOpen = true">
        choose Tailscale</button
      >.
    </p>
    <p v-else class="settings-help">
      GitHub sign-in and private repository connections require the Linux engine on a supported
      browser.
    </p>
  </SettingsSection>
  <template v-else>
    <GitHubSignIn
      :browser="browser"
      :login="login"
      :token-configured="
        settings?.github.auth === 'token' && settings.github.hasPersonalAccessToken
      "
      @changed="emit('changed')"
    />
    <details class="private-settings" :open="connected || githubDirty">
      <summary>Personal access token or GitHub App{{ connected ? ' · Connected' : '' }}</summary>
      <SettingsSection
        anchor="settings-private"
        title="Repository credentials"
        :dirty="githubDirty"
        :busy="busy !== null"
        :error="errors.github"
        :feedback="feedback.github"
        :save-label="busy === 'github' ? 'Checking access…' : 'Save connection'"
        @save="saveGithub"
      >
        <template #description>
          Use a token for public API requests or connect private repositories and GitHub Actions.
          After saving, choose <a href="#settings-repositories">repositories</a> to scan.
        </template>
        <label class="settings-field settings-narrow">
          <span>Authentication</span>
          <select v-model="github.auth">
            <option value="app">GitHub App</option>
            <option value="token">Personal access token</option>
          </select>
        </label>
        <template v-if="github.auth === 'app'">
          <p class="settings-help">
            The App needs read access to Metadata, Contents and Actions, and nothing else. bomscan
            asks GitHub for read-only tokens even when the App has more.
          </p>
          <label class="settings-field settings-narrow"
            ><span>App ID</span
            ><input v-model="github.appId" type="text" inputmode="numeric" autocomplete="off"
          /></label>
          <SecretField
            v-model="github.privateKey"
            v-model:remove="github.removePrivateKey"
            label="Private key"
            :saved="settings?.github.hasPrivateKey === true"
            multiline
          />
          <details v-if="!browser" class="settings-browser" :open="github.clientId !== ''">
            <summary>Connect through the browser (optional)</summary>
            <div class="settings-browser-body">
              <p class="settings-help">
                With the App's client ID, client secret and callback URL, you can sign in to GitHub
                and pick from the installations your account sees.
              </p>
              <label class="settings-field"
                ><span>Client ID</span
                ><input v-model="github.clientId" type="text" autocomplete="off" spellcheck="false"
              /></label>
              <SecretField
                v-model="github.clientSecret"
                v-model:remove="github.removeClientSecret"
                label="Client secret"
                :saved="settings?.github.hasClientSecret === true"
              />
              <label class="settings-field"
                ><span>Callback URL</span
                ><input
                  v-model="github.callbackUrl"
                  type="url"
                  autocomplete="off"
                  spellcheck="false"
                  placeholder="http://localhost:3000/api/github/callback"
              /></label>
              <p class="settings-help settings-callback">
                Enter the same URL as the App's callback URL on GitHub.
                <button type="button" class="text-button" @click="useCurrentAddress">
                  Use this address
                </button>
              </p>
            </div>
          </details>
        </template>
        <template v-else>
          <p class="settings-help">
            A fine-grained token with public read access is enough for public scans. For private
            repositories, grant read access to Metadata and Contents. To read workflow artifacts,
            also grant Actions read access.
          </p>
          <SecretField
            v-model="github.personalAccessToken"
            v-model:remove="github.removePersonalAccessToken"
            label="Personal access token"
            :saved="settings?.github.hasPersonalAccessToken === true"
          />
        </template>
        <p class="settings-help">
          Credentials are stored encrypted
          {{ browser ? 'in this browser’s VM' : 'on this server' }}. Leave a secret blank to keep
          its saved value.
        </p>
      </SettingsSection>
    </details>
  </template>
</template>
