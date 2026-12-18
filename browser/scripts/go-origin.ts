import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Large module ZIPs redirect to storage that browsers cannot read. Keep cmd/go's
 * normal checksum checks and reconstruct only a ZIP lost to a transport error. */
export function originOverlay(temp: string, base: string): Record<string, string> {
  const source = join(base, 'modfetch/proxy.go')
  const body = readFileSync(source, 'utf8')
  const hook =
    'path := "@v/" + encVer + ".zip"\n\tbody, redactedURL, err := p.getBody(ctx, path)\n\tif err != nil {'
  if (!body.includes(hook)) {
    throw new Error('Unrecognized Go SDK module ZIP download.')
  }
  const patched = join(temp, 'proxy.go')
  writeFileSync(
    patched,
    body.replace(
      hook,
      `${hook}
    var transport *url.Error
    if errors.As(err, &transport) {
      return p.originZip(ctx, dst, version, err)
    }`,
    ),
  )
  return {
    [source]: patched,
    [join(base, 'modfetch/bomscan_js.go')]: fileURLToPath(new URL('go-origin.go', import.meta.url)),
  }
}
