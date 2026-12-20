import type { BuildMessage, BuildResult } from '../pilot/messages.ts'
import type { BuildRequest } from '../pilot/repository.ts'

/** One disposable compiler per build. Only an explicit answer releases the requested URL. */
export async function buildProject(
  request: BuildRequest,
  signal: AbortSignal,
  log: (text: string) => void,
  approve: (url: string, respond: (allow: boolean) => void) => void,
): Promise<BuildResult> {
  signal.throwIfAborted()
  const worker = new Worker(new URL('pilot/run.js', location.href), { type: 'module' })
  let deadline: ReturnType<typeof setTimeout> | undefined
  try {
    return await new Promise<BuildResult>((resolve, reject) => {
      if (request.scripts !== 'run') {
        deadline = setTimeout(
          () => {
            reject(
              new Error(
                'Reached the ten-minute limit. Choose a smaller directory or a specific entry point.',
              ),
            )
          },
          10 * 60 * 1000,
        )
      }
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
          approve(data.approval, (allow) => {
            worker.postMessage(allow ? data.approval : null, [])
          })
        } else if ('log' in data) {
          log(data.log)
        } else if ('error' in data) {
          reject(new Error(data.error))
        } else {
          resolve(data)
        }
      })
      worker.postMessage(request, [])
    })
  } finally {
    clearTimeout(deadline)
    worker.terminate()
  }
}
