import type { BuildLog } from './messages.ts'
import { runnerNext } from './runner-next.ts'
import { installRunner } from './runner-pnpm.ts'
import type { RunnerPnpm } from './runner-pnpm.ts'

export interface Installed {
  bytes: Uint8Array<ArrayBuffer>
  copied: string[]
  bundlesOmitted: boolean
}

export interface InstallRequest {
  plan: RunnerPnpm
  workspace: string | undefined
  trace: ReadonlyMap<string, Uint8Array>
  tool: Uint8Array<ArrayBuffer>
}

export type RunnerStep =
  | { files: ReadonlyMap<string, Uint8Array>; tool: Uint8Array<ArrayBuffer>; timeout: number }
  | InstallRequest

export type RunnerMessage =
  | { log: string; percent: number | undefined }
  | { output: Map<string, Uint8Array> | Installed }
  | { error: string }

declare function postMessage(message: RunnerMessage, transfer?: Transferable[]): void

const log: BuildLog = (message, percent) => {
  postMessage({ log: message, percent })
}

async function run(request: RunnerStep): Promise<void> {
  try {
    if ('plan' in request) {
      const output = await installRunner(request, log)
      postMessage({ output }, [output.bytes.buffer])
    } else {
      const { files, tool, timeout } = request
      const output = await runnerNext(files, tool, log, AbortSignal.timeout(timeout))
      postMessage({ output })
    }
  } catch (error) {
    postMessage({ error: error instanceof Error ? error.message : String(error) })
  }
}

globalThis.addEventListener(
  'message',
  (event: MessageEvent<RunnerStep>) => {
    void run(event.data)
  },
  { once: true },
)
