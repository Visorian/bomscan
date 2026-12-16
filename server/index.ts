import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { fileURLToPath } from 'node:url'

import { provideBun } from './bun-audit.ts'
import { engineFromEnvironment } from './computed-engine.ts'
import { dataDirectory } from './data-dir.ts'
import { openDatabase } from './database.ts'
import { GitHubConnector } from './github-connect.ts'
import { GitHubDevice } from './github-device.ts'
import { application } from './http.ts'
import { provideOsvScanner } from './osv-scanner.ts'
import { listenPort } from './port.ts'
import { Refresher, refreshInterval } from './refresh.ts'
import { createSettingsService } from './settings.ts'

const production = process.argv.includes('--production')
// Checked first, so an invalid PORT is reported before any startup work can fail differently.
const port = listenPort(process.env['PORT'])
const interval = refreshInterval(process.env['BOMSCAN_REFRESH_HOURS'])
const root = fileURLToPath(new URL('..', import.meta.url))
const data = dataDirectory(root)
const database = await openDatabase(`${data}/bomscan.db`)
const device = new GitHubDevice(process.env['BOMSCAN_GITHUB_CLIENT_ID'])
const settings = await createSettingsService(database, data, fetch, (rejected) =>
  device.token(rejected),
)
const connector = new GitHubConnector(() => settings.connection())
const engine = engineFromEnvironment(root, data)
const scanner = async (): Promise<Awaited<ReturnType<typeof provideOsvScanner>>> =>
  await provideOsvScanner(`${data}/tools`)
const refresher = new Refresher({
  bun: async () => await provideBun(),
  database,
  engine,
  scanner,
  settings,
})
if (interval !== null) {
  refresher.schedule(interval)
}
const server = createServer()
// Development runs Vite inside this server, so hot updates share its port and process.
const vite = production
  ? null
  : await (
      await import('vite')
    ).createServer({
      appType: 'custom',
      root,
      server: { hmr: { server }, middlewareMode: true },
    })
const handle = application({
  root,
  services: { connector, database, device, engine, refresher, scanner, settings },
  vite,
})
const internalError = 500

async function respond(request: IncomingMessage, response: ServerResponse): Promise<void> {
  try {
    await handle(request, response)
  } catch (error) {
    console.error(error)
    if (!response.headersSent) {
      response.writeHead(internalError, { 'Content-Type': 'text/plain; charset=utf-8' })
    }
    response.end('bomscan could not answer this request. Check the server output.')
  }
}
server.on('request', (request, response) => {
  void respond(request, response)
})
server.listen(port, '127.0.0.1', () => {
  process.stdout.write(`bomscan: http://127.0.0.1:${port}\n`)
})

async function shutdown(): Promise<void> {
  server.close()
  server.closeAllConnections()
  await vite?.close()
  await refresher.close()
  await database.close()
}
process.once('SIGINT', () => {
  void shutdown()
})
process.once('SIGTERM', () => {
  void shutdown()
})
