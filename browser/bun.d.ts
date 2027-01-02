/*
 * The part of Bun's API the build scripts and tests use. The package keeps unkernel
 * as its only dependency, so these few declarations stand in for Bun's own types.
 */
declare namespace Bun {
  function serve(options: {
    readonly hostname: string
    readonly port: number
    readonly fetch: (request: Request) => Promise<Response>
  }): void

  interface BunFile extends Blob {
    readonly slice: (start?: number, end?: number) => BunFile
    readonly exists: () => Promise<boolean>
  }

  function file(path: string): BunFile

  interface BuildOutput {
    readonly success: boolean
    readonly logs: readonly { readonly level: string; readonly message: string }[]
    readonly outputs: readonly { readonly path: string; readonly kind: string }[]
  }

  function build(options: {
    readonly entrypoints: readonly string[]
    readonly external?: readonly string[]
    readonly outdir: string
    readonly target: 'browser'
    readonly format: 'esm' | 'iife'
    readonly minify?: boolean
    readonly naming?: string
    readonly define?: Readonly<Record<string, string>>
  }): Promise<BuildOutput>

  class Archive {
    public constructor(files: Readonly<Record<string, Uint8Array | string>>)
    public bytes(): Promise<Uint8Array>
  }
}

declare module 'bun:test' {
  type Body = () => void | Promise<void>

  interface Test {
    (name: string, body: Body, timeout?: number): void
    readonly each: <T extends readonly unknown[]>(
      table: readonly T[],
    ) => (name: string, body: (...row: T) => void | Promise<void>) => void
  }

  const test: Test

  interface Spy<T> {
    readonly mockResolvedValue: (value: T) => void
    readonly mockRestore: () => void
  }

  function spyOn<K extends string, T>(
    target: Readonly<Record<K, () => Promise<T>>>,
    name: K,
  ): Spy<T>
}

declare module 'esbuild-wasm/wasm_exec.js'
