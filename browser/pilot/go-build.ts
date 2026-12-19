/** Commands for one Go package, or the final executable. Commands run in one worker. */
export interface Job {
  readonly id: string
  readonly pkg: string
  readonly files: string[]
  readonly args: [cwd: string, argv: string[], env?: { GOROOT: '' }][]
  readonly inject: Record<string, string>
}

export interface Work {
  readonly job: Job
  readonly modules: ReadonlyMap<string, WebAssembly.Module>
  readonly source: Map<string, Uint8Array>
}

type Bytes = Uint8Array<ArrayBuffer>

// Compile the tools once per build. All workers share the resulting Wasm modules.
async function tools(directory: string) {
  const modules = await Promise.all(
    ['compile', 'asm', 'pack', 'link'].map(async (name) => {
      const response = await fetch(`${directory}${name}.wasm`)
      if (!response.ok) {
        throw new Error(`Could not load Go's ${name} tool.`)
      }
      return [name, await WebAssembly.compileStreaming(response)] as const
    }),
  )
  return new Map(modules)
}

async function execute(worker: Worker, work: Work, transfer: ArrayBuffer[]): Promise<Bytes> {
  const { pkg } = work.job
  const listeners = new AbortController()
  const options = { signal: listeners.signal }
  try {
    return await new Promise<Bytes>((resolve, reject) => {
      worker.addEventListener(
        'error',
        (event) => {
          reject(new Error(`${pkg}: ${event.message}`))
        },
        options,
      )
      worker.addEventListener(
        'messageerror',
        () => {
          reject(new Error(`Could not read the result for ${pkg}.`))
        },
        options,
      )
      worker.addEventListener(
        'message',
        ({ data }: MessageEvent<Bytes | string>) => {
          if (typeof data === 'string') {
            reject(new Error(`${pkg}: ${data}`))
          } else {
            resolve(data)
          }
        },
        options,
      )
      worker.postMessage(work, transfer)
    })
  } finally {
    listeners.abort()
  }
}

/** Only launch packages whose source and imported archives are ready. */
export async function compileGo(
  jobs: Job[],
  files: Map<string, Uint8Array>,
  log: (message: string) => void,
  directory = './',
  minor = 27,
): Promise<Bytes> {
  const pending = jobs.slice()
  const link = pending.at(-1)
  if (link?.pkg !== 'link') {
    throw new Error('Go build plan has no final link step.')
  }
  const names = new Set(jobs.map((job) => job.id))
  for (const job of jobs) {
    for (const path of job.files) {
      if (!files.has(path) && !names.has(path)) {
        throw new Error(`${job.pkg} needs missing input ${path}.`)
      }
    }
  }

  log('Loading the Go compiler, assembler and linker')
  const modules = await tools(directory)
  const limit = Math.min(8, navigator.hardwareConcurrency || 1, jobs.length)
  const outputs = new Map<string, Bytes>()
  const pool: Worker[] = []
  const active = new Map<Worker, Promise<Worker>>()
  async function launch(worker: Worker, job: Job): Promise<Worker> {
    const source = new Map<string, Uint8Array>()
    const transfer: ArrayBuffer[] = []
    for (const path of job.files) {
      const output = outputs.get(path)
      const data = output ?? files.get(path)
      if (!data) {
        throw new Error(`Missing Go input ${path}.`)
      }
      source.set(path, data)
      // The linker is the last consumer of every archive. CoreDNS has over
      // 700 MB of them, so transfer ownership instead of cloning the lot.
      if (job === link && output) {
        transfer.push(output.buffer)
      }
    }
    const bytes = await execute(worker, { job, modules, source }, transfer)
    outputs.set(job.id, bytes)
    if (outputs.size % 25 === 0 || outputs.size === jobs.length) {
      log(`${String(outputs.size)} / ${String(jobs.length)} · ${job.pkg}`)
    }
    return worker
  }
  try {
    for (let i = 0; i < limit; i++) {
      pool.push(
        new Worker(`./go-worker.js?sdk=${encodeURIComponent(directory)}&minor=${String(minor)}`),
      )
    }
    while (pending.length > 0 || active.size > 0) {
      for (const worker of pool) {
        if (active.has(worker)) {
          continue
        }
        const index = pending.findIndex((job) =>
          job.files.every((path) => files.has(path) || outputs.has(path)),
        )
        if (index === -1) {
          break
        }
        const job = pending.splice(index, 1).at(0)
        if (!job) {
          throw new Error('Missing scheduled Go package.')
        }
        active.set(worker, launch(worker, job))
      }
      if (active.size === 0) {
        throw new Error(`Blocked Go build at ${pending[0]?.pkg ?? 'link'}.`)
      }
      // oxlint-disable-next-line no-await-in-loop -- resume when any worker can take another dependency.
      active.delete(await Promise.race(active.values()))
    }
    const result = outputs.get(link.id)
    if (
      !result ||
      new DataView(result.buffer, result.byteOffset, result.byteLength).getUint32(0) !== 0x7f454c46
    ) {
      throw new Error('Go linker did not produce an ELF executable.')
    }
    return result
  } finally {
    for (const worker of pool) {
      worker.terminate()
    }
  }
}
