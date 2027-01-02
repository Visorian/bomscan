import { hashEntries } from './go-hash.ts'
import type { HashPart, HashReply } from './go-hash.ts'

declare function postMessage(message: HashReply): void

async function run({ bytes, entries }: HashPart): Promise<void> {
  try {
    postMessage(await hashEntries(bytes, entries))
  } catch {
    // The build worker repeats a failed check to report the error.
    postMessage(null)
  }
}

globalThis.addEventListener('message', ({ data }: MessageEvent<HashPart>) => {
  void run(data)
})
