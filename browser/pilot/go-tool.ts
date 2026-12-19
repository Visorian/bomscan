// Go's wasm_exec.js installs this constructor in each worker.
declare class Go {
  readonly importObject: WebAssembly.Imports
  readonly _scheduledTimeouts: Map<number, number>
  argv: string[]
  env: Record<string, string>
  exit: (code: number) => void
  run(instance: WebAssembly.Instance): Promise<void>
}

export async function runTool(
  module: WebAssembly.Module,
  argv: string[],
  env: Record<string, string>,
): Promise<number> {
  const go = new Go()
  go.argv = argv
  go.env = {
    GOOS: 'linux',
    GOARCH: 'amd64',
    CGO_ENABLED: '0',
    GOMAXPROCS: '1',
    GOROOT: '/g',
    GOPATH: '/home/go',
    TMPDIR: '/tmp',
    ...env,
  }
  let status = 0
  go.exit = (code) => {
    status = code
  }
  try {
    await go.run(await WebAssembly.instantiate(module, go.importObject))
    return status
  } finally {
    // A worker outlives each tool. A timer can retain a previous Wasm heap
    // and call back into an exited Go runtime.
    // oxlint-disable-next-line no-underscore-dangle -- wasm_exec.js exposes timer handles here.
    for (const timer of go._scheduledTimeouts.values()) {
      clearTimeout(timer)
    }
  }
}
