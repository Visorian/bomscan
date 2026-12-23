/** Runs in a dedicated classic worker. Only requested slices of the selected file cross into Go. */
declare function importScripts(url: string): void
declare const FileReaderSync: new () => { readAsArrayBuffer: (blob: Blob) => ArrayBuffer }
declare function postMessage(data: unknown, transfer: Transferable[]): void
declare class Go {
  readonly importObject: WebAssembly.Imports
  run(instance: WebAssembly.Instance): Promise<void>
}

async function scan(file: File): Promise<void> {
  importScripts('./wasm_exec.js')
  const go = new Go()
  const reader = new FileReaderSync()
  const response = await fetch('./catalog.wasm')
  if (!response.ok) {
    throw new Error('Could not download the WebAssembly cataloger.')
  }
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject)
  const outcome = { reported: false }
  Object.assign(globalThis, {
    archiveName: file.name,
    archiveSize: file.size,
    readArchive: (offset: number, length: number) =>
      // oxlint-disable-next-line unicorn/prefer-blob-reading-methods -- Go calls ReadAt synchronously.
      new Uint8Array(reader.readAsArrayBuffer(file.slice(offset, offset + length))),
    layerProgress: (current: number, total: number) => {
      postMessage({ current, total }, [])
    },
    scanResult: (json: string, platform: string, error: string) => {
      outcome.reported = true
      postMessage(error === '' ? { json, platform } : { error }, [])
    },
  })
  await go.run(instance)
  if (!outcome.reported) {
    throw new Error('The image cataloger stopped before completing the scan.')
  }
}

async function run(file: File): Promise<void> {
  try {
    await scan(file)
  } catch (error) {
    postMessage({ error: error instanceof Error ? error.message : String(error) }, [])
  }
}

globalThis.addEventListener(
  'message',
  (event: MessageEvent<File>) => {
    void run(event.data)
  },
  { once: true },
)
