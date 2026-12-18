interface Pin {
  readonly url: string
  readonly sha256: string
}

export interface ArchiveFile {
  readonly data: Uint8Array
  readonly executable: boolean
}

// The URL and compressed FileHash come from https://cache.nixos.org/<id>.narinfo.
// Pin both here so future downloads do not trust metadata fetched alongside the payload.
function nar(name: string, sha256: string): Pin {
  return { url: `https://cache.nixos.org/nar/${name}.nar.zst`, sha256 }
}

export const sources = {
  // scygsqzf2r8fz1gprdajqp59qaraddn9
  coredns: nar(
    '1hc8p365fw45mr49whar9pf1l1wpymjch8sacqa5nmivv020xggy',
    '1898feb12b8eb746441a1e01139d12678b33d20f3ccdc92d507a40511e146bbb',
  ),
  // 5qwhfk9wz6dns06j121klb5ywzggcxa5
  mailpit: nar(
    '1yn94k421jrqbjycab951cjzlqvvqfn2jk0y3gpq0wzz7nl2p1lf',
    '6fc22ab4cf569feec712eace15ced075ee88b9ca41b1348c8009fcd498add7f8',
  ),
  // 016krpl20zmy72kmw950xzsyy2q4wmff
  umami: nar(
    '1qc80iixzyqjjrn2z3j436n8n9hx15jhyl8wivazsyvbjaivhz2v',
    '1e169451679d233a42aae9c9f011ee11ba58e128ae422cfa09fa77af291f7111',
  ),
}

export const vendors = {
  // wyffl95xq2fih8kzqgvm561k2pgy8ja5
  coredns: nar(
    '00qjk0gq8v78j3y6kr9f4zd0irnrb7qy8lmhqk1yby5yrawly2n8',
    '3671a3d8f9593e3a55c75624e62119dc418d528bb4d4d4d1340c1ada77014498',
  ),
  // gm1dhmilwj3gkkqmvfa8ci8hndx7r4xs
  mailpit: nar(
    '0cvxrz9hf012a30b1y91ch4f573hwc1bqjj4ms3vdjy37hcqjlbs',
    '25acc250f4988bccfb258c096717715b73bd749ca3beb2b07eab54a70a6de3a6',
  ),
}

// 27v4pn01l0myd6hdlwz3rqnzs1ilrlaq
export const mailpitUI = nar(
  '0zswlqz9kv81sm16s4cm10sfk76vn9vv08fwc3mhirkv2w9a6bnq',
  '43001927447421631d42e6b77ea9ca6c608a9f5823a3507ecce055b3401f1169',
)

/** Check the bytes on every read, including hits in the browser's shared cache. */
export async function download(
  pin: Pin | { url: string; sha512: string },
): Promise<Uint8Array<ArrayBuffer>> {
  const expected = 'sha256' in pin ? pin.sha256 : pin.sha512
  const key = `${pin.url}?integrity=${encodeURIComponent(expected)}`
  const cache =
    typeof caches === 'undefined'
      ? null
      : await caches.open('bomscan-build-inputs').catch(() => null)
  const hit = await cache?.match(key)
  const response = hit ?? (await fetch(pin.url, { credentials: 'omit' }))
  if (!response.ok) {
    throw new Error(`Downloading ${pin.url} failed with HTTP ${String(response.status)}.`)
  }
  const bytes = await response.arrayBuffer()
  const digest = new Uint8Array(
    await crypto.subtle.digest('sha256' in pin ? 'SHA-256' : 'SHA-512', bytes),
  )
  const actual =
    'sha256' in pin
      ? Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('')
      : btoa(String.fromCodePoint(...digest))
  if (actual !== expected) {
    await cache?.delete(key)
    throw new Error(`Integrity check failed for ${pin.url}.`)
  }
  if (!hit) {
    await cache?.put(key, new Response(bytes)).catch(() => null)
  }
  return new Uint8Array(bytes)
}

/** A Nix archive is a sequence of eight-byte-aligned, length-prefixed byte strings. */
function readFiles(bytes: Uint8Array): Map<string, ArchiveFile> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  let offset = 0

  function field(): Uint8Array {
    const length = Number(view.getBigUint64(offset, true))
    const start = offset + 8
    offset = start + Math.ceil(length / 8) * 8
    if (offset > bytes.length) {
      throw new Error('Truncated Nix archive.')
    }
    return bytes.subarray(start, start + length)
  }

  const text = (): string => decoder.decode(field())
  function expect(value: string): void {
    if (text() !== value) {
      throw new Error(`Invalid Nix archive, expected ${value}.`)
    }
  }

  const files = new Map<string, ArchiveFile>()
  const links = new Map<string, string>()

  function regular(): ArchiveFile {
    const tag = text()
    if (tag === 'executable') {
      expect('')
      expect('contents')
    } else if (tag !== 'contents') {
      throw new Error('Expected Nix archive file contents.')
    }
    return { data: field(), executable: tag === 'executable' }
  }

  function directory(prefix: string): void {
    const names = new Set<string>()
    for (let tag = text(); tag !== ')'; tag = text()) {
      if (tag !== 'entry') {
        throw new Error('Expected a Nix archive entry.')
      }
      expect('(')
      expect('name')
      const name = text()
      if (
        !name ||
        name === '.' ||
        name === '..' ||
        name.includes('/') ||
        name.includes('\\') ||
        name.includes('\0') ||
        names.has(name)
      ) {
        throw new Error('Unsafe or duplicate Nix archive name.')
      }
      names.add(name)
      expect('node')
      expect('(')
      expect('type')
      const path = prefix + name
      const type = text()
      if (type === 'directory') {
        directory(`${path}/`)
      } else if (type === 'symlink') {
        expect('target')
        links.set(path, prefix + text())
        expect(')')
      } else if (type === 'regular') {
        files.set(path, regular())
        expect(')')
      } else {
        throw new Error('Unknown Nix archive entry type.')
      }
      expect(')')
    }
  }

  expect('nix-archive-1')
  expect('(')
  expect('type')
  expect('directory')
  directory('')
  if (offset !== bytes.length) {
    throw new Error('Unexpected trailing Nix archive data.')
  }
  // CoreDNS links top-level Markdown files to .github/. Never create a guest symlink.
  for (const [path, target] of links) {
    const file = files.get(target)
    if (!file) {
      throw new Error(`Unsupported Nix archive link at ${path}.`)
    }
    files.set(path, file)
  }
  return files
}

export async function loadArchive(
  pin: Pin,
  decompress: (data: Uint8Array<ArrayBuffer>) => Promise<Uint8Array>,
): Promise<Map<string, ArchiveFile>> {
  return readFiles(await decompress(await download(pin)))
}
