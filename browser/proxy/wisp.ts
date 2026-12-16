/*
 * A Wisp v1 server (https://github.com/MercuryWorkshop/wisp-protocol) for the browser build's
 * guest, on Bun's WebSocket server and TCP sockets. It listens on loopback only, accepts the
 * WebSocket only from the configured page origins, and opens TCP streams only to destinations the
 * allowlist names. UDP streams are refused.
 *
 * Packets are [type u8][stream id u32 LE][payload]:
 *   0x01 CONNECT   stream type u8 (1 TCP, 2 UDP), port u16 LE, host name   client to server
 *   0x02 DATA      bytes                                                    both ways
 *   0x03 CONTINUE  packets the client may send before the next CONTINUE    server to client
 *   0x04 CLOSE     reason u8                                                both ways
 * The server opens with CONTINUE on stream 0, which gives every TCP stream its first credit.
 *
 * Wisp has no credit toward the client, and a browser reads every WebSocket message at once, so the
 * link to the page is the only limit on downloads. While more than HIGH_WATER bytes wait for it,
 * the proxy stops reading from destinations; Bun would otherwise queue up to 16 MiB and then drop
 * packets, which leaves gaps in the page's streams.
 */

const PACKET = { close: 0x04, connect: 0x01, continue: 0x03, data: 0x02 } as const
const TCP = 0x01
const REASON = {
  blocked: 0x48,
  invalid: 0x41,
  networkError: 0x03,
  refused: 0x44,
  voluntary: 0x02,
} as const
/** Packets a stream may send ahead; a new CONTINUE goes out once half of them were written. */
const BUFFER_PACKETS = 128
const HEADER = 5
/** Bytes waiting for the page past which the proxy stops reading from destinations. */
const HIGH_WATER = 1024 * 1024
/** Bytes waiting for the page at or below which the proxy reads from destinations again. */
const LOW_WATER = HIGH_WATER / 4
/** Bun's close code for a page that disconnects without a close frame. */
const NO_CLOSE_FRAME = 1006

interface WispOptions {
  /** The TCP port to listen on, 0 for any free one. The address is always 127.0.0.1. */
  readonly port: number
  /** Page origins allowed to open the WebSocket, compared exactly. */
  readonly origins: readonly string[]
  /** Whether a TCP stream to `host` and `port` may open. */
  readonly allows: (host: string, port: number) => boolean
  readonly log?: (line: string) => void
}

interface WispServer {
  /** The WebSocket URL to give the SDK, such as `ws://127.0.0.1:8791/`. */
  readonly url: string
  readonly stop: () => Promise<void>
}

interface Stream {
  readonly target: string
  socket: Bun.Socket | null
  /** Data the client sent before the socket opened, or that the socket didn't take yet. */
  backlog: Uint8Array[]
  /** DATA packets since the last CONTINUE. */
  received: number
  closed: boolean
  packets: number
  up: number
  down: number
}

interface Session {
  readonly streams: Map<number, Stream>
  /** Whether the destinations' sockets are paused until the page catches up. */
  paused: boolean
}

function packet(type: number, id: number, payload: Uint8Array = new Uint8Array()): Uint8Array {
  const bytes = new Uint8Array(HEADER + payload.length)
  const view = new DataView(bytes.buffer)
  view.setUint8(0, type)
  view.setUint32(1, id, true)
  bytes.set(payload, HEADER)
  return bytes
}

function continuePacket(id: number): Uint8Array {
  const credit = new Uint8Array(4)
  new DataView(credit.buffer).setUint32(0, BUFFER_PACKETS, true)
  return packet(PACKET.continue, id, credit)
}

/** A host name as the allowlist compares it: lower case, without a trailing dot. */
function hostName(raw: string): string {
  const lower = raw.toLowerCase()
  return lower.endsWith('.') ? lower.slice(0, -1) : lower
}

function serveWisp(options: WispOptions): WispServer {
  const log = options.log ?? ((): void => undefined)
  const origins = new Set(options.origins)

  /**
   * Queues a packet for the page and pauses every destination of the session while the page lags.
   * A packet Bun drops would leave a gap in a stream, so a drop ends the session instead.
   */
  function deliver(ws: Bun.ServerWebSocket<Session>, bytes: Uint8Array): void {
    if (ws.send(bytes) === 0) {
      ws.close(1011, 'The proxy could not queue data for the page')
      return
    }
    if (!ws.data.paused && ws.getBufferedAmount() > HIGH_WATER) {
      ws.data.paused = true
      for (const stream of ws.data.streams.values()) {
        stream.socket?.pause()
      }
    }
  }

  function drain(ws: Bun.ServerWebSocket<Session>): void {
    if (ws.data.paused && ws.getBufferedAmount() <= LOW_WATER) {
      ws.data.paused = false
      for (const stream of ws.data.streams.values()) {
        stream.socket?.resume()
      }
    }
  }

  function closeStream(
    ws: Bun.ServerWebSocket<Session>,
    id: number,
    reason: number | null,
    why: string,
  ): void {
    const stream = ws.data.streams.get(id)
    if (stream === undefined || stream.closed) {
      return
    }
    stream.closed = true
    ws.data.streams.delete(id)
    stream.socket?.end()
    if (reason !== null) {
      deliver(ws, packet(PACKET.close, id, Uint8Array.of(reason)))
    }
    log(
      `closed ${stream.target} (${why}), ${String(stream.packets)} packets and ${String(stream.up)} bytes up, ${String(stream.down)} bytes down`,
    )
  }

  /** Writes what the socket takes, keeps the rest, and grants new credit once caught up. */
  function flush(ws: Bun.ServerWebSocket<Session>, id: number, stream: Stream): void {
    const { socket } = stream
    if (socket === null) {
      return
    }
    while (stream.backlog.length > 0) {
      const [next] = stream.backlog
      if (next === undefined) {
        break
      }
      const written = socket.write(next)
      if (written < next.length) {
        stream.backlog[0] = next.subarray(Math.max(written, 0))
        return
      }
      stream.backlog.shift()
    }
    if (stream.received >= BUFFER_PACKETS / 2) {
      stream.received = 0
      deliver(ws, continuePacket(id))
    }
  }

  function open(ws: Bun.ServerWebSocket<Session>, id: number, payload: Uint8Array): void {
    if (id === 0 || ws.data.streams.has(id) || payload.length < 3) {
      deliver(ws, packet(PACKET.close, id, Uint8Array.of(REASON.invalid)))
      return
    }
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
    const type = view.getUint8(0)
    const port = view.getUint16(1, true)
    const host = hostName(new TextDecoder().decode(payload.subarray(3)))
    const target = `${host}:${String(port)}`
    if (type !== TCP) {
      log(`refused UDP to ${target}`)
      deliver(ws, packet(PACKET.close, id, Uint8Array.of(REASON.invalid)))
      return
    }
    if (!options.allows(host, port)) {
      log(`refused ${target}: not on the allowlist`)
      deliver(ws, packet(PACKET.close, id, Uint8Array.of(REASON.blocked)))
      return
    }
    const stream: Stream = {
      backlog: [],
      closed: false,
      down: 0,
      packets: 0,
      received: 0,
      socket: null,
      target,
      up: 0,
    }
    ws.data.streams.set(id, stream)
    log(`allowed ${target}`)
    void connect(ws, id, stream, host, port)
  }

  async function connect(
    ws: Bun.ServerWebSocket<Session>,
    id: number,
    stream: Stream,
    host: string,
    port: number,
  ): Promise<void> {
    let socket: Bun.Socket
    try {
      socket = await Bun.connect({
        hostname: host,
        port,
        socket: {
          close: () => {
            closeStream(ws, id, REASON.voluntary, 'remote closed')
          },
          connectError: (_socket, error) => {
            closeStream(ws, id, REASON.refused, `connect failed: ${error.message}`)
          },
          data: (_socket, data) => {
            stream.down += data.length
            deliver(ws, packet(PACKET.data, id, data))
          },
          drain: () => {
            flush(ws, id, stream)
          },
          error: (_socket, error) => {
            closeStream(ws, id, REASON.networkError, error.message)
          },
        },
      })
    } catch (error) {
      const why = error instanceof Error ? error.message : String(error)
      closeStream(ws, id, REASON.refused, `connect failed: ${why}`)
      return
    }
    if (stream.closed) {
      socket.terminate()
      return
    }
    stream.socket = socket
    if (ws.data.paused) {
      socket.pause()
    }
    flush(ws, id, stream)
  }

  function receive(ws: Bun.ServerWebSocket<Session>, message: string | Uint8Array): void {
    if (typeof message === 'string' || message.length < HEADER) {
      ws.close(1003, 'Wisp sends binary packets of at least 5 bytes')
      return
    }
    const view = new DataView(message.buffer, message.byteOffset, message.byteLength)
    const type = view.getUint8(0)
    const id = view.getUint32(1, true)
    const payload = message.subarray(HEADER)
    if (type === PACKET.connect) {
      open(ws, id, payload)
      return
    }
    const stream = ws.data.streams.get(id)
    if (stream === undefined) {
      return
    }
    if (type === PACKET.data) {
      stream.packets += 1
      stream.up += payload.length
      stream.received += 1
      // The WebSocket may reuse its buffer for the next message.
      stream.backlog.push(payload.slice())
      flush(ws, id, stream)
    } else if (type === PACKET.close) {
      closeStream(ws, id, null, 'client closed')
    }
  }

  const server = Bun.serve<Session>({
    fetch: (request, bun) => {
      const origin = request.headers.get('origin')
      if (origin === null || !origins.has(origin)) {
        log(`refused a WebSocket from ${origin ?? 'a client without Origin'}`)
        return new Response('This origin may not use the proxy.\n', { status: 403 })
      }
      // Bun answers an upgraded request itself.
      return bun.upgrade(request, { data: { paused: false, streams: new Map() } })
        ? undefined
        : new Response('The Wisp proxy takes WebSocket connections only.\n', { status: 426 })
    },
    hostname: '127.0.0.1',
    port: options.port,
    websocket: {
      close: (ws, code, reason) => {
        log(
          code === NO_CLOSE_FRAME
            ? 'the page disconnected without a close frame'
            : `the page closed the WebSocket with ${String(code)}${reason === '' ? '' : ` (${reason})`}`,
        )
        for (const id of ws.data.streams.keys()) {
          closeStream(ws, id, null, 'WebSocket closed')
        }
      },
      drain,
      message: receive,
      open: (ws) => {
        deliver(ws, continuePacket(0))
      },
    },
  })
  return {
    stop: async () => {
      await server.stop(true)
    },
    url: `ws://127.0.0.1:${String(server.port)}/`,
  }
}

export { BUFFER_PACKETS, serveWisp }
export type { WispOptions, WispServer }
