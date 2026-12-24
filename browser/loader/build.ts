import type { BuildRequest } from '../../shared/findings-model.ts'
import { gitlabCache } from '../pilot/inputs.ts'
import type { BuildLog, BuildMessage, BuildResult } from '../pilot/messages.ts'
import type { WorkspaceOption } from '../pilot/pnpm-workspace.ts'

const goFetchFailure = /\bGet "(https:\/\/[^"\s]+)": net\/http: fetch\(\) failed/gu

/** Keep command output in the log so one failed command cannot fill the page. */
export function buildFailure(error: unknown): { message: string; details?: string } {
  const fallback = 'The build failed.'
  if (!(error instanceof Error)) {
    return { message: fallback }
  }
  // cmd/go includes the download progress already streamed to the log.
  const details = error.message
    .split('\n')
    .filter((line) => !line.startsWith('go: downloading '))
    .join('\n')
    .trim()
  for (const [, address] of details.matchAll(goFetchFailure)) {
    if (URL.parse(address ?? '')?.origin !== 'https://proxy.golang.org') {
      continue
    }
    return {
      message:
        'Could not download Go modules from proxy.golang.org. See the build log for details.',
      details,
    }
  }
  const end = details.indexOf('\n')
  if (end !== -1 || details.length > 240) {
    const first = end > 0 && end <= 240 ? details.slice(0, end) : fallback
    return {
      message: `${first} See the build log for details.`,
      details,
    }
  }
  return { message: details || fallback }
}

async function discardCache(name: string): Promise<void> {
  if (typeof caches !== 'undefined') {
    await caches.delete(name).catch(() => false)
  }
}

/** One disposable worker per build. Only an explicit answer releases the requested URL. */
export async function buildProject(
  request: BuildRequest | File,
  signal: AbortSignal,
  log: BuildLog,
  approve: (url: string, respond: (allow: boolean) => void) => void,
  choose: (options: WorkspaceOption[], respond: (path: string) => void) => void,
): Promise<BuildResult> {
  signal.throwIfAborted()
  // Retire the unbounded cache from earlier versions, including interrupted scans.
  await discardCache('bomscan-build-inputs')
  signal.throwIfAborted()
  const worker = new Worker(new URL('pilot/run.js', location.href), { type: 'module' })
  let deadline: ReturnType<typeof setTimeout> | undefined
  let left = 10 * 60 * 1000
  let completed = false
  try {
    const result = await new Promise<BuildResult>((resolve, reject) => {
      let started = 0
      function resume(): void {
        if (!(request instanceof File) && request.scripts === 'run') {
          return
        }
        started = Date.now()
        deadline = setTimeout(() => {
          reject(
            new Error(
              'Reached the ten-minute limit. Choose a smaller directory or a specific entry point.',
            ),
          )
        }, left)
      }
      /** Waiting for an answer does not count toward the limit. */
      function pause(): void {
        clearTimeout(deadline)
        left -= Date.now() - started
      }
      resume()
      signal.addEventListener(
        'abort',
        () => {
          reject(new Error('Build cancelled.'))
        },
        { once: true },
      )
      worker.addEventListener('error', (event) => {
        reject(new Error(event.message || 'The build worker stopped unexpectedly.'))
      })
      worker.addEventListener('message', ({ data }: MessageEvent<BuildMessage>) => {
        if ('approval' in data) {
          pause()
          approve(data.approval, (allow) => {
            resume()
            worker.postMessage(allow ? data.approval : null, [])
          })
        } else if ('workspaces' in data) {
          pause()
          choose(data.workspaces, (path) => {
            resume()
            worker.postMessage(path, [])
          })
        } else if ('log' in data) {
          log(data.log, data.percent)
        } else if ('error' in data) {
          reject(new Error(data.error))
        } else {
          resolve(data)
        }
      })
      worker.postMessage(request, [])
    })
    completed = true
    return result
  } finally {
    clearTimeout(deadline)
    worker.terminate()
    // Keep rate-limited GitLab inputs for a retry after a failed download.
    if (completed || signal.aborted) {
      await discardCache(gitlabCache)
    }
  }
}
