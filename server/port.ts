const DEFAULT_PORT = 3000
const MAX_PORT = 65_535

/**
 * The port to listen on: 3000 when PORT is unset, otherwise its numeric value.
 * Anything `listen` would reject or silently replace, such as `abc` or `0`, fails with the value as given.
 */
function listenPort(value?: string): number {
  if (value === undefined) {
    return DEFAULT_PORT
  }
  const port = Number(value)
  if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) {
    throw new Error(`PORT must be an integer from 1 to ${MAX_PORT}, got ${JSON.stringify(value)}.`)
  }
  return port
}

export { listenPort }
