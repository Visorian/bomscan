import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'

// NixOS lacks the loader the GNU build expects, so it uses the static binary.
export function configureTsrs(): void {
  if ((process.env['TSRS_BINARY'] ?? '') !== '' || !existsSync('/etc/NIXOS')) {
    return
  }

  const { resolve } = createRequire(import.meta.url)
  try {
    const pkg = createRequire(resolve('tsrs/package.json')).resolve(
      `@tsrs/linux-${process.arch}-musl/package.json`,
    )
    process.env['TSRS_BINARY'] = join(dirname(pkg), 'tsrs')
  } catch (error) {
    throw new Error("On NixOS, install the static tsrs binary with bun install --libc='*'.", {
      cause: error,
    })
  }
}
