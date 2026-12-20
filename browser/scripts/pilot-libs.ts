import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, renameSync, rmSync } from 'node:fs'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'

const alpine = 'https://dl-cdn.alpinelinux.org/alpine/v3.25/main/aarch64'
const sources = 'https://distfiles.alpinelinux.org/distfiles/v3.25'
const gcc = 'https://raw.githubusercontent.com/gcc-mirror/gcc/releases/gcc-15.2.0'
const libraries = [
  {
    pkg: 'musl-1.2.6-r7.apk',
    sha256: '1940044c6e276d36caa76b930eed6b091509c0e016c8bad63ca7f39937bc25ec',
    member: 'lib/ld-musl-aarch64.so.1',
    path: 'lib/ld-musl-aarch64.so.1',
  },
  {
    pkg: 'libgcc-15.2.0-r9.apk',
    sha256: 'd6f0e4e381dc6b91d80d5d9b4754737d31b91397e708a02709eb4bec4fc0c30d',
    member: 'usr/lib/libgcc_s.so.1',
    path: 'lib/libgcc_s.so.1',
  },
  {
    pkg: 'libstdc++-15.2.0-r9.apk',
    sha256: 'c43039a3fcb19da9d81497b1a6143e77815ad84ec473ca3b63e11de5d8704775',
    // Store the library at its SONAME so the guest does not need to recreate the package symlink.
    member: 'usr/lib/libstdc++.so.6.0.34',
    path: 'lib/libstdc++.so.6',
  },
]

async function download(url: string, expected: string): Promise<Uint8Array> {
  const response = await fetch(url)
  if (!response.ok) {
    throw new Error(`GET ${url} returned HTTP ${response.status}.`)
  }
  const bytes = new Uint8Array(await response.arrayBuffer())
  if (createHash('sha256').update(bytes).digest('hex') !== expected) {
    throw new Error(`SHA-256 mismatch for ${url}.`)
  }
  return bytes
}

// The browser boots unkernel's BusyBox. Only Bun needs these three extra files.
export async function prepareLibraries(out: string): Promise<void> {
  const packages = await Promise.all(
    libraries.map(async ({ pkg, sha256, member, path }) => ({
      member,
      path,
      input: await download(`${alpine}/${pkg}`, sha256),
    })),
  )
  const cwd = mkdtempSync('/tmp/bomscan-pilot-libs.')
  try {
    for (const { member, path, input } of packages) {
      execFileSync('tar', ['-xpzf', '-', member], { cwd, input, stdio: 'pipe' })
      if (member !== path) {
        renameSync(join(cwd, member), join(cwd, path))
      }
    }
    execFileSync(
      'tar',
      [
        '-czf',
        join(out, 'runtime-libs.tar.gz'),
        '--numeric-owner',
        '--owner=0',
        '--group=0',
        ...libraries.map(({ path }) => path),
      ],
      { cwd },
    )
  } finally {
    rmSync(cwd, { force: true, recursive: true })
  }
}

export async function runtimeNotices(licenses: string): Promise<string> {
  const [source, gpl, exception, bun] = await Promise.all([
    download(
      `${sources}/musl-1.2.6.tar.gz`,
      'd585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a',
    ),
    download(`${gcc}/COPYING3`, '8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903'),
    download(
      `${gcc}/COPYING.RUNTIME`,
      '9d6b43ce4d8de0c878bf16b54d8e7a10d9bd42b75178153e3af6a815bdc90f74',
    ),
    download(
      'https://raw.githubusercontent.com/oven-sh/bun/bun-v1.4.2/LICENSE.md',
      'b9caf52728691b4057e371232c221a132883198be2f3d2ddf92c90404c984b1a',
    ),
  ])
  const musl = execFileSync('tar', ['-xOzf', '-', 'musl-1.2.6/COPYRIGHT'], { input: source })
  await Promise.all([
    writeFile(join(licenses, 'musl.txt'), musl),
    writeFile(join(licenses, 'COPYING3'), gpl),
    writeFile(join(licenses, 'COPYING.RUNTIME'), exception),
    writeFile(join(licenses, 'bun.md'), bun),
  ])
  return `## Browser build runtime

The browser downloads [Bun 1.4.2](https://github.com/oven-sh/bun/tree/bun-v1.4.2) from npm as @oven/bun-linux-aarch64-musl. Bun uses the MIT license. Its [license notices](bun.md) cover the bundled libraries and explain how to relink JavaScriptCore.

For projects that request pnpm, the browser downloads the project's exact [pnpm](https://github.com/pnpm/pnpm) release from npm as @pnpm/exe.linux-arm64-musl. The npm registry lists the MIT license for this executable.

The browser includes three unmodified AArch64 libraries from Alpine Linux 3.25.

- The musl loader and C library come from musl 1.2.6-r7. See the [MIT license and credits](musl.txt), [source archive](${sources}/musl-1.2.6.tar.gz) and [Alpine build script and patches](https://github.com/alpinelinux/aports/tree/68e3a21a1aa6cc7d2b493f6dcf2e3489d85bccac/main/musl).
- libgcc and libstdc++ come from GCC 15.2.0-r9. See the [GNU GPL version 3](COPYING3), [GCC Runtime Library Exception 3.1](COPYING.RUNTIME), [source archive](${sources}/gcc-15.2.0.tar.xz) and [Alpine build script and patches](https://github.com/alpinelinux/aports/tree/21530a8b7b00b34c648a6b3744d461f32203a885/main/gcc).
`
}
