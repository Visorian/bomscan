/*
 * The part of Bun's API the proxy, the build scripts and the tests use. The package keeps unkernel
 * as its only dependency, so these few declarations stand in for Bun's own types.
 */
declare namespace Bun {
  interface ServerWebSocket<T> {
    readonly data: T
    /** Bytes queued, -1 when queued past backpressure, 0 when dropped past the limit. */
    readonly send: (data: Uint8Array) => number
    readonly close: (code?: number, reason?: string) => void
    /** Bytes queued by send() that haven't reached the socket yet. */
    readonly getBufferedAmount: () => number
  }

  interface Server<T> {
    readonly port: number
    readonly upgrade: (request: Request, options: { data: T }) => boolean
    readonly stop: (closeActiveConnections?: boolean) => Promise<void>
  }

  interface ServeOptions<T> {
    readonly hostname: string
    readonly port: number
    readonly fetch: (
      request: Request,
      server: Server<T>,
    ) => Response | undefined | Promise<Response | undefined>
    readonly websocket?: {
      readonly open?: (ws: ServerWebSocket<T>) => void
      readonly message: (ws: ServerWebSocket<T>, message: string | Uint8Array) => void
      readonly close?: (ws: ServerWebSocket<T>, code: number, reason: string) => void
      /** Called when queued data reached the socket after backpressure. */
      readonly drain?: (ws: ServerWebSocket<T>) => void
    }
  }

  function serve<T = undefined>(options: ServeOptions<T>): Server<T>

  interface Socket {
    readonly write: (data: Uint8Array | string) => number
    readonly end: () => void
    readonly terminate: () => void
    /** Stops reading from the socket, so the peer sees TCP backpressure. */
    readonly pause: () => void
    readonly resume: () => void
  }

  interface SocketHandler {
    readonly data?: (socket: Socket, data: Uint8Array) => void
    readonly drain?: (socket: Socket) => void
    readonly close?: (socket: Socket, error?: Error) => void
    readonly error?: (socket: Socket, error: Error) => void
    readonly connectError?: (socket: Socket, error: Error) => void
  }

  function connect(options: {
    readonly hostname: string
    readonly port: number
    readonly socket: SocketHandler
  }): Promise<Socket>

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
    readonly target: 'browser' | 'bun'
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
  function beforeAll(body: Body): void
  function afterAll(body: Body): void
}
