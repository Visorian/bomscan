import { makeRequest, runTsc } from '@tsrs/wasm/core'
import { MemoryFs } from 'unkernel/web'
import type { HostCommand } from 'unkernel/web'

import { fields, parse } from '../../shared/json.ts'
import { download } from './inputs.ts'
import type { BuildLog } from './messages.ts'
import { unpackPackage } from './npm-archive.ts'
import { CHANGED, wrapTool } from './tool-wrapper.ts'
import { Transaction } from './transaction.ts'

const release = '7.1.2'
const name = 'bomscan-tsc'
export const tsrs = {
  url: `https://registry.npmjs.org/@tsrs/wasm/-/wasm-${release}.tgz`,
  sha512:
    'LNlX6AQt5YysEiokPG8PLAiGE9u3wNJA49SvnBco/nUaphp7t7/l3yplJYahB07m8HhzC1Q7XsfI0U8HWG7eng==',
}

const LINK = /(?:^|\/)\.bin\/tsc$/u
const PACKAGE_ROOT = /^.*\/node_modules\/(?:@[^/]+\/)?[^/]+(?=\/)/u
const SUPPORTED = /^[67]\./u
// Modes that tsrs lacks or answers with its own version, and response files, which can hold them.
const OWN_MODE = /^(?:--?(?:all|api|generatetrace|h|help|init|lsp|v|version|w|watch)|@.*)$/iu
// Source files and manifests can contain both words without configuring the compiler.
const NO_CONFIG = /(?:\.[cm]?[jt]sx?|\.tsbuildinfo|\/package\.json)$/u
const PLUGINS = /["']plugins["']/u
const TRANSFORM = /["']transform["']/u

class CompilerFiles extends Transaction {
  override readFile(path: string): Uint8Array {
    const bytes = super.readFile(path)
    if (!NO_CONFIG.test(path)) {
      const text = new TextDecoder().decode(bytes)
      if (PLUGINS.test(text) && TRANSFORM.test(text)) {
        this.problem ??= `${path} configures a transform plugin.`
      }
    }
    return bytes
  }
}

async function loadTsrs(): Promise<WebAssembly.Module> {
  const files = new MemoryFs()
  await unpackPackage(await download(tsrs), ['tsrs'], files)
  return await WebAssembly.compile(files.readFile('tsrs/tsrs.wasm').slice())
}

/** The compiler behind a link, if its package is TypeScript 6 or 7. */
function compilerAt(
  files: Transaction,
  link: string,
): { target: string; version: string } | undefined {
  try {
    const target = files.realpath(link)
    const manifest = files.readFile(`${PACKAGE_ROOT.exec(target)?.[0] ?? ''}/package.json`)
    const pkg = fields(parse(new TextDecoder().decode(manifest)))
    const version = pkg.get('version')
    return pkg.get('name') === 'typescript' &&
      typeof version === 'string' &&
      SUPPORTED.test(version)
      ? { target, version }
      : undefined
  } catch {
    // The package can lack this file, and only its own command reports that.
    return undefined
  }
}

/** Runs the project's tsc calls with tsrs in this worker, and in the guest if that fails. */
export function tscCommand(
  mounts: ReadonlyMap<string, MemoryFs>,
  log: BuildLog,
  load = loadTsrs,
): {
  commands: Record<string, HostCommand>
  /** What compiled the project so far. */
  compilers: ReadonlySet<string>
  /** Replaces the tsc links of TypeScript 6 and 7 among `links`, which name files in `root`. */
  replace: (root: string, links: Iterable<string>) => void
} {
  const versions = new Map<string, string>()
  const compilers = new Set<string>()
  let loading: Promise<WebAssembly.Module> | undefined

  function replace(root: string, links: Iterable<string>) {
    const fs = mounts.get(root)
    for (const link of links) {
      if (!fs || !LINK.test(link)) {
        continue
      }
      const compiler = compilerAt(new Transaction(mounts), `${root}/${link}`)
      if (compiler && wrapTool(fs, link, compiler.target, name)) {
        versions.set(compiler.target, compiler.version)
      }
    }
  }

  const command: HostCommand = async ({ args: [target = '', ...args], cwd, signal, ...io }) => {
    const version = versions.get(target)
    if (version === undefined) {
      return 1
    }
    try {
      const mode = args.find((arg) => OWN_MODE.test(arg))
      if (mode !== undefined) {
        throw new Error(`tsrs does not handle ${mode}.`)
      }
      if (!loading) {
        log(`Loading tsrs ${release} to compile TypeScript`)
        loading = load()
      }
      const module = await loading
      signal.throwIfAborted()
      const files = new CompilerFiles(mounts)
      const decoder = new TextDecoder()
      let text = ''
      const write = (chunk: Uint8Array) => {
        text += decoder.decode(chunk, { stream: true })
      }
      const { exitCode } = runTsc(module, makeRequest(args, { cwd }), files, {
        stdout: write,
        stderr: write,
      })
      if (files.problem !== undefined) {
        throw new Error(files.problem)
      }
      if (exitCode !== 0) {
        throw new Error(`tsrs exited with ${String(exitCode)}. ${text.trim()}`)
      }
      if (text) {
        const writer = io.stdout.getWriter()
        await writer.write(text)
        writer.releaseLock()
      }
      signal.throwIfAborted()
      files.commit()
      log(`tsc · tsrs ${release} compiled ${cwd} in place of TypeScript ${version}`)
      compilers.add(`tsrs ${release} in place of TypeScript ${version}`)
      return files.changed ? CHANGED : 0
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      log(`tsc · Running the project's TypeScript ${version} in the guest. ${reason.slice(0, 300)}`)
      compilers.add(`the project's TypeScript ${version}`)
      return 1
    }
  }
  return { commands: { [name]: command }, compilers, replace }
}
