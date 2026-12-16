import { afterAll, beforeAll, test } from 'bun:test'
/*
 * The proxy against the pinned SDK's own Wisp client, over real sockets: a local TCP echo server
 * for an exact transfer, and api.osv.dev for the allowlist the browser build ships.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:net'
import { Duplex } from 'node:stream'
import { connect as connectTls } from 'node:tls'

import { wispBackend } from 'unkernel/node'
import type { NetConnection, WispBackend } from 'unkernel/node'

import { allows } from '../proxy/allowlist.ts'
import { BUFFER_PACKETS, serveWisp } from '../proxy/wisp.ts'

const ORIGIN = 'http://localhost:8790'
/** More than Bun's 16 MiB WebSocket send limit plus what the loopback socket buffers hold. */
const DOWNLOAD_BYTES = 64 * 1024 * 1024
const STALL_MS = 1500
const ECHO_HOST = '127.0.0.1'
const HEADER_END = '\r\n\r\n'
const OK_STATUS = /^HTTP\/1\.1 200 /u
const PACKETS_UP = /, (?<packets>\d+) packets and (?<bytes>\d+) bytes up,/u
const WS_SCHEME = /^ws/u

const lines: string[] = []
const echo = createServer((socket) => {
  socket.pipe(socket)
})
let echoPort = 0
const download = randomBytes(DOWNLOAD_BYTES)
/** Sends `download` to each connection as fast as the connection takes it, then ends. */
const source = createServer((socket) => {
  socket.end(download)
})
let sourcePort = 0
let proxyUrl = ''
let stopProxy = async (): Promise<void> => {}

beforeAll(async () => {
  echo.listen(0, ECHO_HOST)
  await once(echo, 'listening')
  const address = echo.address()
  echoPort = typeof address === 'object' && address !== null ? address.port : 0
  source.listen(0, ECHO_HOST)
  await once(source, 'listening')
  const sourceAddress = source.address()
  sourcePort = typeof sourceAddress === 'object' && sourceAddress !== null ? sourceAddress.port : 0
  const proxy = serveWisp({
    allows: (host, port) =>
      (host === ECHO_HOST && (port === echoPort || port === sourcePort)) || allows(host, port),
    log: (line) => {
      lines.push(line)
    },
    origins: [ORIGIN],
    port: 0,
  })
  proxyUrl = proxy.url
  stopProxy = async () => {
    await proxy.stop()
  }
})

afterAll(async () => {
  await stopProxy()
  echo.close()
  source.close()
})

function backend(origin = ORIGIN): WispBackend {
  return wispBackend(proxyUrl, { headers: { Origin: origin } })
}

interface Opened {
  readonly connection: NetConnection
  readonly received: () => Buffer
  /** Settles with the close error, or null for a clean close. */
  readonly closed: Promise<Error | null>
}

function open(wisp: WispBackend, host: string, port: number): Opened {
  const chunks: Uint8Array[] = []
  const closed = Promise.withResolvers<Error | null>()
  const connection = wisp.connect(
    { host, port },
    {
      onClose: (error) => {
        closed.resolve(error)
      },
      onConnect: () => {},
      onData: (data) => {
        chunks.push(data.slice())
      },
      onDrain: () => {},
      onEnd: () => {},
    },
  )
  return { closed: closed.promise, connection, received: () => Buffer.concat(chunks) }
}

/** Lets the client's queued writes go out, so each write is a packet of its own. */
async function tick(): Promise<void> {
  await new Promise((resolve) => {
    setImmediate(resolve)
  })
}

/** Calls `write` with each chunk on a turn of its own. */
async function writeEach(chunks: readonly Uint8Array[], write: (chunk: Uint8Array) => void) {
  await chunks.reduce(async (previous, chunk) => {
    await previous
    write(chunk)
    await tick()
  }, Promise.resolve())
}

async function until(done: () => boolean, what: string, deadline = Date.now() + 20_000) {
  if (done()) {
    return
  }
  if (Date.now() > deadline) {
    throw new Error(`timed out waiting for ${what}`)
  }
  await new Promise((resolve) => {
    setTimeout(resolve, 10)
  })
  await until(done, what, deadline)
}

/** The proxy's log line for the closed stream to `target`, once it is there. */
async function closedLine(target: string): Promise<{ packets: number; bytes: number }> {
  const prefix = `closed ${target} `
  await until(() => lines.some((line) => line.startsWith(prefix)), `the close of ${target}`)
  const groups = PACKETS_UP.exec(lines.find((line) => line.startsWith(prefix)) ?? '')?.groups
  return { bytes: Number(groups?.['bytes']), packets: Number(groups?.['packets']) }
}

test('allows GHCR pulls and layer redirects only on their exact HTTPS hosts', () => {
  for (const host of ['ghcr.io', 'pkg-containers.githubusercontent.com']) {
    assert.ok(allows(host, 443))
    assert.ok(!allows(host, 80))
    assert.ok(!allows(`${host}.example.com`, 443))
  }
  assert.ok(!allows('other.githubusercontent.com', 443))
})

test('allows base pulls and Debian packages without opening HTTP for arbitrary hosts', () => {
  assert.ok(allows('registry-1.docker.io', 443))
  assert.ok(allows('biceptypes.azurecr.io', 443))
  assert.ok(allows('wus3managed232.blob.core.windows.net', 443))
  assert.ok(!allows('wus3managed233.blob.core.windows.net', 443))
  assert.ok(allows('deb.debian.org', 80))
  assert.ok(!allows('registry-1.docker.io', 80))
  assert.ok(!allows('deb.debian.org.example.com', 80))
  assert.ok(!allows('deb.debian.org', 8080))
})

test('carries a transfer of many times the initial credit to an allowed destination and back', async () => {
  const wisp = backend()
  const stream = open(wisp, ECHO_HOST, echoPort)
  const sent = Array.from({ length: BUFFER_PACKETS * 8 }, (_, index) =>
    new Uint8Array(1024).fill(index % 251),
  )
  await writeEach(sent, (chunk) => {
    stream.connection.write(chunk)
  })
  const expected = Buffer.concat(sent)
  await until(() => stream.received().length >= expected.length, 'the echo')
  assert.deepEqual(stream.received(), expected)
  stream.connection.destroy()
  // Writes queued while the credit is spent go out together, so there may be fewer packets.
  const { bytes, packets } = await closedLine(`${ECHO_HOST}:${String(echoPort)}`)
  assert.equal(bytes, expected.length)
  assert.ok(packets > BUFFER_PACKETS * 4, `${String(packets)} packets went up`)
  wisp.close()
})

test('reaches an allowlisted host on port 443 with TLS, sending more packets than the initial credit', async () => {
  const wisp = backend()
  let connection: NetConnection | null = null
  // TLS runs end to end over the stream, as the guest's does.
  const socket = new Duplex({
    destroy: (error, callback) => {
      connection?.destroy()
      callback(error)
    },
    read: () => {},
    write: (chunk: Buffer, _encoding, callback) => {
      connection?.write(chunk)
      callback()
    },
  })
  connection = wisp.connect(
    { host: 'api.osv.dev', port: 443 },
    {
      onClose: (error) => {
        if (error === null) {
          socket.push(null)
        } else {
          socket.destroy(error)
        }
      },
      onConnect: () => {},
      onData: (data) => {
        socket.push(Buffer.from(data))
      },
      onDrain: () => {},
      onEnd: () => {
        socket.push(null)
      },
    },
  )
  const tls = connectTls({ servername: 'api.osv.dev', socket })
  const chunks: Buffer[] = []
  tls.on('data', (chunk: Buffer) => {
    chunks.push(chunk)
  })
  await once(tls, 'secureConnect')
  const queries = Array.from({ length: 400 }, (_, index) => ({
    package: { ecosystem: 'npm', name: `bomscan-proxy-check-${String(index)}` },
    version: '1.0.0',
  }))
  const body = Buffer.from(JSON.stringify({ queries }))
  tls.write(
    `POST /v1/querybatch HTTP/1.1\r\nHost: api.osv.dev\r\nContent-Type: application/json\r\nContent-Length: ${String(body.length)}\r\nConnection: close${HEADER_END}`,
  )
  const pieces = Array.from({ length: Math.ceil(body.length / 64) }, (_, index) =>
    body.subarray(index * 64, index * 64 + 64),
  )
  await writeEach(pieces, (piece) => {
    tls.write(piece)
  })
  await until(() => Buffer.concat(chunks).toString('latin1').includes(HEADER_END), 'the response')
  assert.match(Buffer.concat(chunks).toString('latin1'), OK_STATUS)
  tls.destroy()
  const { packets } = await closedLine('api.osv.dev:443')
  assert.ok(packets > BUFFER_PACKETS, `${String(packets)} packets went up, more than the credit`)
  wisp.close()
})

/** The header and payload length of the server frame `bytes` starts with, once all of it is there. */
function frameAt(bytes: Buffer): { header: number; length: number } | null {
  const short = (bytes[1] ?? 0) & 0x7f
  let header = 2
  let length = short
  if (short === 126 && bytes.length >= 4) {
    header = 4
    length = bytes.readUInt16BE(2)
  } else if (short === 127 && bytes.length >= 10) {
    header = 10
    length = Number(bytes.readBigUInt64BE(2))
  } else if (short >= 126) {
    return null
  }
  return bytes.length >= header + length ? { header, length } : null
}

/**
 * A WebSocket client on a plain TCP socket, so that it can stop reading as a slow link to a phone
 * does. It opens one TCP stream to `target` and hashes what arrives for it until the proxy closes
 * the stream.
 */
async function slowDownload(target: number): Promise<{
  readonly socket: Bun.Socket
  readonly done: Promise<{ bytes: number; sha256: string }>
  readonly bytes: () => number
}> {
  const host = Buffer.from(ECHO_HOST)
  const connectPacket = Buffer.alloc(8 + host.length)
  connectPacket.writeUInt8(0x01, 0)
  connectPacket.writeUInt32LE(1, 1)
  connectPacket.writeUInt8(0x01, 5)
  connectPacket.writeUInt16LE(target, 6)
  host.copy(connectPacket, 8)
  const hash = createHash('sha256')
  const done = Promise.withResolvers<{ bytes: number; sha256: string }>()
  let bytes = 0
  let pending = Buffer.alloc(0)
  let upgraded = false
  const socket = await Bun.connect({
    hostname: ECHO_HOST,
    port: Number(new URL(proxyUrl).port),
    socket: {
      data: (client, chunk) => {
        pending = Buffer.concat([pending, chunk])
        if (!upgraded) {
          const end = pending.indexOf(HEADER_END)
          if (end === -1) {
            return
          }
          upgraded = true
          pending = pending.subarray(end + HEADER_END.length)
          // Bun reads no frames sent before its 101. Client frames are masked; a zero mask keeps them.
          client.write(
            Buffer.concat([
              Buffer.from([0x82, 0x80 | connectPacket.length, 0, 0, 0, 0]),
              connectPacket,
            ]),
          )
        }
        for (;;) {
          const frame = frameAt(pending)
          if (frame === null) {
            return
          }
          const { header, length } = frame
          const wisp = pending.subarray(header, header + length)
          pending = pending.subarray(header + length)
          if (wisp.readUInt32LE(1) === 1 && wisp[0] === 0x02) {
            bytes += wisp.length - 5
            hash.update(wisp.subarray(5))
          } else if (wisp.readUInt32LE(1) === 1 && wisp[0] === 0x04) {
            done.resolve({ bytes, sha256: hash.digest('hex') })
          }
        }
      },
    },
  })
  socket.write(
    `GET / HTTP/1.1\r\nHost: ${ECHO_HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\nOrigin: ${ORIGIN}${HEADER_END}`,
  )
  return { bytes: () => bytes, done: done.promise, socket }
}

/** Settles once `bytes` stops growing, with what arrived and no hash, as no CLOSE did. */
async function stalled(bytes: () => number, last = -1): Promise<{ bytes: number; sha256: string }> {
  if (bytes() === last) {
    return { bytes: last, sha256: 'none, the stream never closed' }
  }
  const seen = bytes()
  await new Promise((resolve) => {
    setTimeout(resolve, STALL_MS)
  })
  return await stalled(bytes, seen)
}

test('delivers a download intact to a page that reads slower than the destination sends', async () => {
  const { bytes, done, socket } = await slowDownload(sourcePort)
  await until(() => lines.includes(`allowed ${ECHO_HOST}:${String(sourcePort)}`), 'the stream')
  socket.pause()
  await new Promise((resolve) => {
    setTimeout(resolve, STALL_MS)
  })
  socket.resume()
  const received = await Promise.race([done, stalled(bytes)])
  socket.end()
  assert.deepEqual(received, {
    bytes: DOWNLOAD_BYTES,
    sha256: createHash('sha256').update(download).digest('hex'),
  })
})

test.each<[string, string, number]>([
  ['a host not on the allowlist', 'example.com', 443],
  ['another port on an allowlisted host', 'api.osv.dev', 80],
])('refuses %s', async (_what, host, port) => {
  const wisp = backend()
  const error = await open(wisp, host, port).closed
  assert.equal(error?.message, 'wisp: blocked by the proxy')
  assert.ok(lines.includes(`refused ${host}:${String(port)}: not on the allowlist`))
  wisp.close()
})

test('refuses a UDP stream, also to an allowlisted host', async () => {
  const wisp = backend()
  const closed = Promise.withResolvers<Error | null>()
  wisp.udp(
    { host: 'api.osv.dev', port: 443 },
    {
      onClose: (error) => {
        closed.resolve(error)
      },
      onMessage: () => {},
    },
  )
  assert.equal((await closed.promise)?.message, 'wisp: invalid info')
  assert.ok(lines.includes('refused UDP to api.osv.dev:443'))
  wisp.close()
})

test.each<[string, string | null]>([
  ['without an Origin', null],
  ['from a foreign Origin', 'https://example.com'],
  ['from an Origin that only starts like an allowed one', `${ORIGIN}.example.com`],
])('refuses the WebSocket handshake %s', async (_what, origin) => {
  const response = await fetch(proxyUrl.replace(WS_SCHEME, 'http'), {
    headers: {
      Connection: 'Upgrade',
      'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
      'Sec-WebSocket-Version': '13',
      Upgrade: 'websocket',
      ...(origin === null ? {} : { Origin: origin }),
    },
  })
  assert.equal(response.status, 403)
  await response.body?.cancel()
})

test('gives the SDK no stream when its page origin is not allowed', async () => {
  const wisp = backend('https://example.com')
  const error = await open(wisp, ECHO_HOST, echoPort).closed
  assert.equal(error?.message, 'wisp server unavailable')
  wisp.close()
})
