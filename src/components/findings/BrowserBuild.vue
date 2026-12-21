<script setup lang="ts" vapor>
import { nextTick, onScopeDispose, ref, shallowRef, useTemplateRef } from 'vue'

import { buildFailure, buildProject } from '../../../browser/loader/build.ts'
import type { WorkspaceOption } from '../../../browser/pilot/pnpm-workspace.ts'
import type { BuildRequest } from '../../../browser/pilot/repository.ts'
import { importTargetName } from '../../../shared/import-keys.ts'
import { buildRunning, jspi } from '../../composables/engine.ts'
import { plural } from '../../utils/findings-order.ts'
import AppIcon from '../app/AppIcon.vue'

const emit = defineEmits<{ saved: [key: string] }>()
const localRust = ref(false)
const binary = useTemplateRef<HTMLInputElement>('binary')
const repository = ref('')
const revision = ref('')
const directory = ref('')
const entry = ref('')
const pythonVersion = ref('3.14')
const scripts = ref<NonNullable<BuildRequest['scripts']>>('auto')
const log = ref<string[]>([])
const logOutput = useTemplateRef<HTMLPreElement>('logOutput')
const status = ref('')
const progress = ref(0)
const error = ref('')
const workspace = shallowRef<{ options: WorkspaceOption[]; respond: (path: string) => void }>()
const selected = ref('')
const approval = shallowRef<{ url: string; respond: (allow: boolean) => void }>()
const results = shallowRef<
  {
    name: string
    artifact: string | null
    sbom: string | null
    filename: string | undefined
    components: number | undefined
    scope: string
  }[]
>([])
let controller: AbortController | undefined

function clearDownloads(): void {
  for (const result of results.value) {
    if (result.artifact) {
      URL.revokeObjectURL(result.artifact)
    }
    if (result.sbom) {
      URL.revokeObjectURL(result.sbom)
    }
  }
  results.value = []
}

onScopeDispose(() => {
  controller?.abort()
  clearDownloads()
})

async function appendLog(message: string): Promise<void> {
  const output = logOutput.value
  const follow =
    output &&
    output.clientHeight > 0 &&
    output.scrollHeight - output.clientHeight - output.scrollTop <= 2
  log.value.push(message)
  if (follow) {
    await nextTick()
    output.scrollTop = output.scrollHeight
  }
}

function report(message: string, percent?: number): void {
  void appendLog(message)
  status.value = message
  if (percent !== undefined) {
    progress.value = percent
  }
}

function scanPackage(): void {
  if (selected.value) {
    workspace.value?.respond(selected.value)
    workspace.value = undefined
  }
}

function answer(allow: boolean): void {
  approval.value?.respond(allow)
  approval.value = undefined
}

async function start(): Promise<void> {
  if (buildRunning.value) {
    return
  }
  const file = binary.value?.files?.[0]
  if (localRust.value && !file) {
    return
  }
  const request: BuildRequest | File = file ?? {
    repository: repository.value.trim(),
    directory: directory.value.trim(),
    entry: entry.value.trim(),
    ref: revision.value.trim(),
    scripts: scripts.value,
    pythonVersion: pythonVersion.value.trim() || '3.14',
  }
  clearDownloads()
  controller = new AbortController()
  const { signal } = controller
  log.value = []
  progress.value = 0
  error.value = ''
  status.value = 'Starting the build…'
  buildRunning.value = true
  try {
    const build = await buildProject(
      request,
      signal,
      report,
      (url, respond) => {
        approval.value = { url, respond }
      },
      (options, respond) => {
        selected.value = ''
        workspace.value = { options, respond }
      },
    )
    results.value = build.outputs.map(({ artifact, sbom, components, scope }) => ({
      name: artifact.name,
      artifact: file ? null : URL.createObjectURL(artifact),
      sbom: sbom ? URL.createObjectURL(sbom) : null,
      filename: sbom?.name,
      components,
      scope,
    }))
    report(
      file ? 'Reading the embedded Cargo inventory' : `Reading SBOMs for commit ${build.sha}`,
      85,
    )
    const { saveBuild } = await import('../../../browser/loader/direct.ts')
    const key = await saveBuild(
      request instanceof File ? request : request.repository,
      build,
      signal,
      report,
    )
    progress.value = 100
    status.value = `Saved ${importTargetName(key)} in this browser.`
    emit('saved', key)
  } catch (error_) {
    if (signal.aborted) {
      status.value =
        results.value.length > 0
          ? 'OSV check cancelled. Results were not saved.'
          : 'Build cancelled.'
    } else {
      status.value = ''
      const failure = buildFailure(error_)
      error.value = failure.message
      if (failure.details) {
        void appendLog(failure.details)
      }
    }
  } finally {
    if (binary.value) {
      binary.value.value = ''
    }
    controller = undefined
    workspace.value = undefined
    approval.value = undefined
    buildRunning.value = false
  }
}
</script>

<template>
  <section class="browser-build" aria-labelledby="build-title">
    <div class="build-heading">
      <h2 id="build-title">{{ localRust ? 'Scan a local Rust binary' : 'Build from GitHub' }}</h2>
      <button type="button" class="button" :disabled="buildRunning" @click="localRust = !localRust">
        {{ localRust ? 'Build from GitHub' : 'Scan a local Rust binary' }}
      </button>
    </div>
    <p v-if="localRust">
      Choose a Linux ELF file with embedded Cargo metadata (<code>.dep-v0</code>). The file stays in
      this tab. Bomscan sends only crates.io names and versions to OSV.
    </p>
    <p v-else>
      Scan a public Go, JavaScript, TypeScript, Python or Rust project. Bomscan saves the SBOMs in
      this browser and sends package names and versions to OSV.
    </p>
    <p v-if="!localRust && !jspi" class="notice" role="status">
      This browser lacks WebAssembly JSPI. You can scan Python and Rust dependencies and standalone
      Go commands, plus supported pnpm workspaces. Bundling JavaScript or TypeScript and scanning
      runtime images need JSPI.
    </p>
    <form @submit.prevent="start">
      <div class="build-source">
        <label v-if="localRust">
          Rust binary
          <input ref="binary" type="file" class="input" required :disabled="buildRunning" />
        </label>
        <label v-else
          >Public repository
          <input
            v-model="repository"
            class="input"
            required
            :disabled="buildRunning"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            placeholder="owner/repository or GitHub URL"
          />
        </label>
        <label v-if="!localRust"
          >Build mode
          <select v-model="scripts" class="input" :disabled="buildRunning">
            <option value="auto">Automatic · 10 min limit</option>
            <option value="run">Run project scripts · no time limit</option>
            <option value="skip">Skip project scripts · 10 min limit</option>
          </select>
        </label>
        <button v-if="buildRunning" type="button" class="button" @click="controller?.abort()">
          Cancel
        </button>
        <button v-else type="submit" class="button button-primary">
          {{ localRust ? 'Scan binary' : 'Build and scan' }}
        </button>
      </div>
      <details v-if="!localRust">
        <summary>Build options</summary>
        <div class="build-options">
          <label
            >Branch, tag or commit<input
              v-model="revision"
              class="input"
              :disabled="buildRunning"
              spellcheck="false"
              placeholder="Default branch"
          /></label>
          <label
            >Project directory<input
              v-model="directory"
              class="input"
              :disabled="buildRunning"
              spellcheck="false"
              placeholder="Repository root"
          /></label>
          <label
            >Entry point<input
              v-model="entry"
              class="input"
              :disabled="buildRunning"
              spellcheck="false"
              placeholder="Detect automatically"
          /></label>
          <label
            >CPython on Linux x86_64
            <input
              v-model="pythonVersion"
              class="input"
              :disabled="buildRunning"
              list="python-versions"
              placeholder="3.14"
              autocomplete="off"
            />
            <datalist id="python-versions">
              <option
                v-for="minor in [15, 14, 13, 12, 11, 10, 9, 8]"
                :key="minor"
                :value="`3.${minor}`"
              />
            </datalist>
          </label>
        </div>
        <p>
          Set a Go package directory or comma-separated script paths to skip project scripts and
          runtime assembly. Paths are relative to the project directory.
        </p>
        <p>
          For a mixed Python or Rust project, enter
          <code>uv.lock</code>, <code>poetry.lock</code>, <code>Pipfile.lock</code>,
          <code>requirements.txt</code> or <code>Cargo.lock</code> as the entry point. For
          requirements.txt, Bomscan asks PyPI for dependency metadata. Unpinned versions may change.
        </p>
        <p>
          Go scans resolve dependencies without compiling an executable. The first scan downloads
          about 55 MiB of tools and standard library files. Large projects can still use several GB
          of memory.
          <a href="./pilot/licenses/NOTICE.md">Software notices</a>
        </p>
      </details>
      <p v-if="!localRust && scripts === 'auto'">
        Automatic prioritizes the runtime SBOM when available. Python scans use Linux x86_64.
        Cargo.lock gives partial coverage. Check the scope below each result.
      </p>
      <p v-else-if="!localRust && scripts === 'run'">
        Project scripts run in an isolated Linux guest. Builds can take over an hour. Keep this tab
        open.
      </p>
    </form>
    <form v-if="workspace" class="workspace" @submit.prevent="scanPackage">
      <label
        >Workspace package
        <select v-model="selected" class="input" required>
          <option value="" disabled>Choose a package</option>
          <option v-for="item in workspace.options" :key="item.path" :value="item.path">
            {{ item.name }} · {{ item.path }}
          </option>
        </select>
      </label>
      <button class="button button-primary" type="submit" :disabled="!selected">
        Scan package
      </button>
      <p>
        Scans this package’s production dependencies for Linux x64, including linked workspaces.
      </p>
    </form>
    <div v-if="approval" class="approval" role="alert">
      <strong>Allow this download for this build?</strong>
      <p>
        The project requested this URL. Check the address before sending a request. The browser
        omits cookies and credentials.
      </p>
      <code>{{ approval.url }}</code>
      <button type="button" class="button" @click="answer(false)">Deny</button>
      <button type="button" class="button" @click="answer(true)">Allow download</button>
    </div>
    <div v-if="status" class="build-progress">
      <progress
        v-if="buildRunning || progress === 100"
        aria-label="Scan progress"
        max="100"
        :value="progress"
      />
      <div role="status" class="build-status">
        <AppIcon v-if="buildRunning" name="refresh" class="spinning" />
        <span :title="status">{{ status }}</span>
      </div>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <details v-if="log.length">
      <summary>Build log</summary>
      <pre ref="logOutput" tabindex="0">{{ log.join('\n') }}</pre>
    </details>
    <div v-for="result in results" :key="result.name" class="build-result">
      <strong>{{
        result.components === undefined ? 'Unscanned' : plural(result.components, 'component')
      }}</strong>
      <a v-if="result.artifact" :download="result.name" :href="result.artifact">{{
        result.name
      }}</a>
      <span v-else>{{ result.name }}</span>
      <a v-if="result.sbom" :download="result.filename" :href="result.sbom">CycloneDX JSON</a>
      <p>{{ result.scope }}</p>
    </div>
  </section>
</template>

<style scoped>
.browser-build {
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
  padding: clamp(16px, 2vw, 24px);
  margin-bottom: var(--section-gap);
  overflow-wrap: anywhere;
}
.build-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
h2 {
  font-size: var(--text-lg);
}
p {
  color: var(--muted);
  margin: 5px 0 0;
}
form > p,
details p {
  font-size: var(--text-sm);
}
.workspace,
.build-source,
.build-options {
  display: grid;
  align-items: end;
  grid-template-columns: minmax(0, 1fr) auto auto;
  gap: 12px;
  margin-top: 16px;
}
.workspace {
  grid-template-columns: minmax(0, 1fr) auto;
}
.workspace p {
  grid-column: 1 / -1;
  margin: 0;
}
.workspace select {
  min-width: 0;
  width: 100%;
}
.build-options {
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr));
}
label {
  display: grid;
  min-width: 0;
  gap: 4px;
  font-weight: 600;
}
.input {
  font-weight: 400;
}
details {
  margin-top: 12px;
}
summary {
  cursor: pointer;
  width: fit-content;
}
a,
summary {
  color: var(--accent);
  font-weight: 600;
}
a:hover {
  text-decoration: underline;
}
.approval,
pre {
  padding: 12px;
  border-radius: var(--radius-md);
  background: var(--sunken);
  margin: 12px 0 0;
}
.approval {
  border: 1px solid var(--warning);
}
.approval code {
  display: block;
  margin-block: 8px;
}
.approval button {
  margin-right: 8px;
}
pre {
  max-height: 200px;
  overflow: auto;
  white-space: pre-wrap;
}
.error {
  color: var(--danger);
}
.build-progress,
.build-result {
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid var(--line);
}
progress {
  display: block;
  width: 100%;
  height: 6px;
  margin-bottom: 10px;
  border: 0;
  border-radius: 3px;
  overflow: hidden;
  appearance: none;
  background: var(--sunken);
  accent-color: var(--accent);
}
progress::-webkit-progress-bar {
  background: var(--sunken);
}
progress::-webkit-progress-value {
  background: var(--accent);
}
progress::-moz-progress-bar {
  background: var(--accent);
}
.build-status,
.build-result {
  display: flex;
  gap: 4px 14px;
  align-items: center;
}
.build-status span {
  display: -webkit-box;
  min-width: 0;
  height: 2lh;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
}
.build-status svg {
  flex: 0 0 16px;
  height: 16px;
  color: var(--accent);
}
.build-result {
  flex-wrap: wrap;
}
.build-result p {
  flex-basis: 100%;
  margin: 0;
}
@media (max-width: 780px) {
  .workspace,
  .build-source,
  .build-options {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
