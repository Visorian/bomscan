import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const browser = fileURLToPath(new URL('..', import.meta.url))

export async function bundleSite(out: string, build: string): Promise<void> {
  async function bundleScript(
    entry: string,
    format: 'esm' | 'iife',
    name: string,
    define: Record<string, string>,
  ): Promise<void> {
    const result = await Bun.build({
      define,
      entrypoints: [join(browser, entry)],
      format,
      minify: true,
      naming: name,
      outdir: out,
      target: 'browser',
    })
    const problems = result.logs.filter((log) => log.level === 'error' || log.level === 'warning')
    if (!result.success || problems.length > 0) {
      throw new Error(`bundling ${entry}: ${problems.map((log) => log.message).join('; ')}`)
    }
  }

  await bundleScript('loader/main.ts', 'esm', 'loader.js', {
    BOMSCAN_BUILD: build,
    BOMSCAN_GITHUB_CLIENT_ID: JSON.stringify(process.env['BOMSCAN_GITHUB_CLIENT_ID']?.trim() ?? ''),
  })
  await bundleScript('sw/sw.ts', 'iife', 'sw.js', {})
  await bundleScript('loader/landing.ts', 'esm', 'landing.js', {})
  await bundleScript('loader/archive.ts', 'iife', 'archive.js', {})
}

export async function bundlePilot(out: string): Promise<void> {
  const entries = ['run', 'go-worker', 'pnpm-install', 'source-inventory', 'runner']
  await Promise.all(
    entries.map(async (name) => {
      const built = await Bun.build({
        entrypoints: [join(browser, 'pilot', `${name}.ts`)],
        outdir: out,
        target: 'browser',
        external: ['*/pnpm-install.js', '*/source-inventory.js', '*/runner.js'],
        naming: `${name}.js`,
        format: name === 'go-worker' ? 'iife' : 'esm',
        minify: true,
      })
      if (!built.success) {
        throw new Error(built.logs.map((entry) => entry.message).join('\n'))
      }
    }),
  )
}

// Check all standalone scripts without building the guest or downloading the SDK.
if (import.meta.main) {
  const out = join(browser, '.cache/scripts')
  await bundleSite(out, '{}')
  await bundlePilot(join(out, 'pilot'))
}
