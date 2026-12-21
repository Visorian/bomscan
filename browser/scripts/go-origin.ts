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
  // The download path has already verified the full ZIP against go.sum.
  // Keep Unzip's checks on paths, collisions and sizes, then register the
  // compressed slices instead of copying every target's sources into RAM.
  const zip = join(base, '../../vendor/golang.org/x/mod/zip/zip.go')
  const extract = readFileSync(zip, 'utf8')
  const destination = 'dst := filepath.Join(dir, name)'
  if (!extract.includes(destination)) {
    throw new Error('Unrecognized Go SDK module extraction.')
  }
  const lazy = join(temp, 'zip.go')
  writeFileSync(
    lazy,
    extract.replace('import (', 'import (\n"syscall/js"').replace(
      destination,
      `${destination}
    if zf.Method == zip.Deflate || zf.Method == zip.Store {
      offset, err := zf.DataOffset()
      if err != nil { return err }
      mounted := js.Global().Get("fs").Call(
        "mountZip", zipFile, dst, offset, zf.CompressedSize64, zf.UncompressedSize64, zf.Method == zip.Deflate,
      )
      if !mounted.Bool() {
        return fmt.Errorf("cannot mount module file %s", name)
      }
      continue
    }`,
    ),
  )
  return {
    [zip]: lazy,
    [source]: patched,
    [join(base, 'modfetch/bomscan_js.go')]: fileURLToPath(new URL('go-origin.go', import.meta.url)),
  }
}
