import { computed, onScopeDispose, ref, shallowRef } from 'vue'
import type { ComputedRef, Ref, ShallowRef } from 'vue'

import { ROOT_BUILD } from '../../browser/pilot/messages.ts'
import type { WorkspaceOption } from '../../browser/pilot/pnpm-workspace.ts'
import type { ArtifactKind, BuildRequest, RepositoryBuild } from '../../shared/findings-model.ts'
import { importTargetName } from '../../shared/import-keys.ts'
import { buildLabel } from '../utils/build-scans.ts'

interface Download {
  readonly name: string
  readonly artifact: string | null
  readonly sbom: string | null
  readonly filename: string | undefined
  readonly components: number | undefined
  readonly scope: string
  readonly kind: ArtifactKind | undefined
}

interface BuildState {
  readonly running: Ref<boolean>
  /** Whether the build is paused until the user answers. */
  readonly waiting: ComputedRef<boolean>
  /** The repository or file being built. */
  readonly name: Ref<string>
  readonly status: Ref<string>
  readonly progress: Ref<number>
  readonly errors: Ref<string[]>
  readonly log: Ref<string[]>
  readonly results: ShallowRef<readonly Download[]>
  /** The packages of a workspace, while the build waits for a choice. */
  readonly workspace: ShallowRef<
    { readonly options: WorkspaceOption[]; readonly choose: (path: string) => void } | undefined
  >
  /** A download the project asks for, while the build waits for an answer. */
  readonly approval: ShallowRef<
    { readonly url: string; readonly answer: (allow: boolean) => void } | undefined
  >
  /** Builds and saves one source. Answers its storage key, or null when that failed. */
  readonly start: (source: BuildRequest | File) => Promise<string | null>
  /** Repeats saved builds whose branch moved. */
  readonly refresh: (
    builds: readonly RepositoryBuild[],
  ) => Promise<{ readonly cancelled: boolean; readonly rebuilt: number }>
  readonly cancel: () => void
}

/** The browser build this page runs, one at a time. */
export function useBuild(): BuildState {
  const running = ref(false)
  const name = ref('')
  const status = ref('')
  const progress = ref(0)
  const errors = ref<string[]>([])
  const log = ref<string[]>([])
  const results: BuildState['results'] = shallowRef([])
  const workspace: BuildState['workspace'] = shallowRef()
  const approval: BuildState['approval'] = shallowRef()
  const waiting = computed(() => workspace.value !== undefined || approval.value !== undefined)
  let controller = new AbortController()

  function clearDownloads(): void {
    for (const url of results.value.flatMap((entry) => [entry.artifact, entry.sbom])) {
      if (url !== null) {
        URL.revokeObjectURL(url)
      }
    }
    results.value = []
  }

  function report(message: string, percent?: number): void {
    log.value.push(message)
    status.value = message
    if (percent !== undefined) {
      progress.value = percent
    }
  }

  /** One build, repeating the saved choice in a workspace that still has it. */
  async function build(
    source: BuildRequest | File,
    signal: AbortSignal,
    chosen?: string,
  ): Promise<string | null> {
    const [{ buildFailure, buildProject }, { saveBuild }] = await Promise.all([
      import('../../browser/loader/build.ts'),
      import('../../browser/loader/direct.ts'),
    ])
    const local = source instanceof File
    name.value = local ? source.name : source.repository
    progress.value = 0
    const gone = new AbortController()
    try {
      const built = await buildProject(
        source,
        AbortSignal.any([signal, gone.signal]),
        report,
        (url, respond) => {
          approval.value = {
            answer: (allow) => {
              approval.value = undefined
              status.value = allow ? 'Downloading the approved file' : 'Continuing without the file'
              respond(allow)
            },
            url,
          }
        },
        (options, respond) => {
          if (chosen !== undefined) {
            // Another package would be saved beside this one, which every refresh then repeats.
            if (chosen === ROOT_BUILD || options.some((option) => option.path === chosen)) {
              respond(chosen)
            } else {
              gone.abort()
            }
            return
          }
          workspace.value = {
            choose: (path) => {
              workspace.value = undefined
              report(path === ROOT_BUILD ? 'Reading the project' : `Reading packages for ${path}`)
              respond(path)
            },
            options,
          }
        },
      )
      results.value = [
        ...results.value,
        ...built.outputs.map(({ artifact, sbom, components, kind, scope }) => ({
          artifact: local ? null : URL.createObjectURL(artifact),
          components,
          filename: sbom?.name,
          kind,
          name: artifact.name,
          sbom: sbom ? URL.createObjectURL(sbom) : null,
          scope,
        })),
      ]
      report(
        local ? 'Reading the embedded Cargo inventory' : `Reading SBOMs for commit ${built.sha}`,
        85,
      )
      const key = await saveBuild(source, built, signal, report)
      progress.value = 100
      status.value = `Saved ${local ? importTargetName(key) : buildLabel({ ...built, request: source })}`
      return key
    } catch (error) {
      if (!signal.aborted) {
        const { details, message } = gone.signal.aborted
          ? {
              details: undefined,
              message: `${chosen ?? ''} is no longer in the workspace. Scan the repository again.`,
            }
          : buildFailure(error)
        errors.value.push(local ? message : `${source.repository}: ${message}`)
        if (details !== undefined) {
          log.value.push(details)
        }
      }
      return null
    } finally {
      workspace.value = undefined
      approval.value = undefined
    }
  }

  async function run<T>(work: (signal: AbortSignal) => Promise<T>): Promise<T> {
    clearDownloads()
    controller = new AbortController()
    log.value = []
    errors.value = []
    progress.value = 0
    name.value = ''
    status.value = 'Starting…'
    running.value = true
    try {
      return await work(controller.signal)
    } finally {
      if (controller.signal.aborted) {
        status.value = 'Cancelled'
      } else if (progress.value < 100) {
        status.value = ''
      }
      running.value = false
    }
  }

  /** Whether a saved build was repeated because its branch, tag or commit moved. */
  async function repeat(saved: RepositoryBuild, signal: AbortSignal): Promise<boolean> {
    const { repository } = saved.request
    // A saved full build without a package ran the root script.
    const chosen = saved.workspace ?? (saved.request.scripts === 'run' ? ROOT_BUILD : undefined)
    name.value = repository
    report('Checking for new commits')
    const { buildChanged } = await import('../../browser/loader/direct.ts')
    try {
      return (
        (await buildChanged(saved, signal)) && (await build(saved.request, signal, chosen)) !== null
      )
    } catch (error) {
      if (!signal.aborted) {
        const reason = error instanceof Error ? error.message : 'Could not read GitHub.'
        errors.value.push(`${repository}: ${reason}`)
      }
      return false
    }
  }

  async function refresh(
    builds: readonly RepositoryBuild[],
  ): Promise<{ readonly cancelled: boolean; readonly rebuilt: number }> {
    return await run(async (signal) => {
      let rebuilt = 0
      for (const saved of builds) {
        if (signal.aborted) {
          break
        }
        // oxlint-disable-next-line no-await-in-loop -- One build at a time fits a tab's memory.
        rebuilt += (await repeat(saved, signal)) ? 1 : 0
      }
      return { cancelled: signal.aborted, rebuilt }
    })
  }

  function cancel(): void {
    controller.abort()
  }
  onScopeDispose(() => {
    cancel()
    clearDownloads()
  })

  return {
    approval,
    cancel,
    errors,
    log,
    name,
    progress,
    refresh,
    results,
    running,
    start: async (source) => await run(async (signal) => await build(source, signal)),
    status,
    waiting,
    workspace,
  }
}

export type { BuildState }
