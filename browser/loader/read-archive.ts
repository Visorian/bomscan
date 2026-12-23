import { parse } from '../../shared/json.ts'

interface ArchiveScan {
  readonly document: unknown
  /** What the cataloger says of the image besides its SBOM: its platform and coverage. */
  readonly record: unknown
}
type ArchiveMessage =
  | { current: number; total: number }
  | { json: string; record: string }
  | { error: string }

/** Give only the dedicated cataloger the selected file. Its WebAssembly loads on demand. */
export async function readArchive(
  file: File,
  signal: AbortSignal,
  progress: (message: string) => void,
): Promise<ArchiveScan> {
  signal.throwIfAborted()
  const worker = new Worker(new URL('archive.js', location.href))
  try {
    return await new Promise<ArchiveScan>((resolve, reject) => {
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
          resolve({ document: parse(data.json), record: parse(data.record) })
        } else {
          reject(new Error(data.error))
        }
      })
      worker.postMessage(file, [])
    })
  } finally {
    worker.terminate()
  }
}
