/* Runs a program to completion, as osv-scanner is run. */
import { execFile } from 'node:child_process'
import type { ExecException } from 'node:child_process'

/** A program that exited unsuccessfully, ran out of time, or could not start. */
class ProcessError extends Error {
  /** The exit code, or null when the program was stopped or never started. */
  public readonly exitCode: number | null
  public readonly timedOut: boolean
  public readonly stderr: string
  /** What the program wrote before it exited, which some programs fill on a non-zero exit too. */
  public readonly stdout: string

  public constructor(error: ExecException, stdout: string, stderr: string) {
    super(error.message, { cause: error })
    this.name = 'ProcessError'
    this.exitCode = typeof error.code === 'number' ? error.code : null
    this.timedOut = error.killed === true
    this.stderr = stderr
    this.stdout = stdout
  }
}

/** Runs a program to completion, answering its output. */
async function runProcess(
  file: string,
  args: readonly string[],
  options: {
    readonly timeout: number
    readonly maxBuffer?: number
    /** Variables added to the server's environment for this run. */
    readonly env?: Readonly<Record<string, string>>
    /** The whole environment instead of the server's, for programs that read untrusted config. */
    readonly environment?: Readonly<Record<string, string>>
    readonly cwd?: string
    /** Stops the program, which then rejects as stopped. */
    readonly signal?: AbortSignal | undefined
  },
): Promise<{ readonly stdout: string }> {
  const { env, environment, ...rest } = options
  const settings = {
    ...rest,
    encoding: 'utf8' as const,
    env: environment ?? { ...process.env, ...env },
  }
  return await new Promise((resolve, reject) => {
    execFile(file, args, settings, (error, stdout, stderr) => {
      if (error === null) {
        resolve({ stdout })
      } else {
        reject(new ProcessError(error, stdout, stderr))
      }
    })
  })
}

export { ProcessError, runProcess }
