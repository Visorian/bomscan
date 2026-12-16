import { parse } from '../../shared/json.ts'

type ArchiveMessage = { current: number; total: number } | { json: string } | { error: string }

/** Give only the dedicated cataloger the selected file. Its WebAssembly loads on demand. */
export async function readArchive(
  file: File,
  signal: AbortSignal,
  progress: (message: string) => void,
): Promise<unknown> {
  signal.throwIfAborted()
  const worker = new Worker(new URL('archive.js', location.href))
  try {
    const text = await new Promise<string>((resolve, reject) => {
      signal.addEventListener(
        'abort',
        () => {
          reject(new Error('Scan cancelled.'))
        },
        { once: true },
      )
      worker.addEventListener('error', () => {
        reject(
          new Error('Could not run the image cataloger. Try a smaller image or import an SBOM.'),
        )
      })
      worker.addEventListener('message', ({ data }: MessageEvent<ArchiveMessage>) => {
        if ('current' in data) {
          progress(`Scanning ${file.name} · Layer ${data.current} of ${data.total}`)
        } else if ('json' in data) {
          resolve(data.json)
        } else {
          reject(new Error(data.error))
        }
      })
      worker.postMessage(file, [])
    })
    return parse(text)
  } finally {
    worker.terminate()
  }
}
