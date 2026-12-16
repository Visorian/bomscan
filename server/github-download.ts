/** The storage a download redirects to; its URL carries its own short-lived grant. */
export async function location(response: Response): Promise<URL> {
  await response.body?.cancel()
  const url = URL.parse(response.headers.get('location') ?? '')
  if (url?.protocol !== 'https:') {
    throw new Error('GitHub did not redirect the download to secure storage.')
  }
  return url
}

/** A response body of at most `limit` bytes; a larger one stops downloading and fails. */
export async function readLimited(
  body: ReadableStream<Uint8Array> | null,
  limit: number,
): Promise<Buffer> {
  if (body === null) {
    return Buffer.alloc(0)
  }
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of body) {
    size += chunk.byteLength
    if (size > limit) {
      // Leaving the loop cancels the rest of the stream.
      throw new Error(`The download is larger than ${limit} bytes.`)
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}
