import { makeRequest, runTsc } from '@tsrs/wasm/core'
import { MemoryFs } from 'unkernel/web'
import type { HostCommand } from 'unkernel/web'

import { fields, parse } from '../../shared/json.ts'
import { download } from './inputs.ts'
import type { BuildLog } from './messages.ts'
import { unpackPackage } from './npm-archive.ts'
import { CHANGED, FALLBACK, wrapTool } from './tool-wrapper.ts'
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
const OWN_MODE =
  /^(?:--?(?:all|api|generate(?:cpuprofile|trace)|h|help|init|lsp|v|version|w|watch)|@.*)$/iu
const BUILD = /^--?b(?:uild)?$/iu
const VERBOSE = /^-v$/iu
const DRY = /^-d$/iu
// These calls print or prepare something and compile nothing.
const QUERY = /^--?(?:all|api|clean|dry|h|help|init|listfilesonly|lsp|showconfig|v|version)$/iu
// Source files and manifests can contain both words without configuring the compiler.
const NO_CONFIG = /(?:\.[cm]?[jt]sx?|\.tsbuildinfo|\/package\.json)$/u
const PLUGINS = /["']plugins["']/u
const TRANSFORM = /["']transform["']/u
const PROFILE = /["']generate(?:CpuProfile|Trace)["']/iu
const MAJOR = /(?<![\d.+-])\d+/gu
const BY_VERSION = /typesVersions|types@/u

/** The version ranges by which a manifest chooses declarations. */
function typeRanges(text: string): string[] {
  const ranges: string[] = []
  try {
    JSON.parse(text, (key, value: unknown) => {
      if (key === 'typesVersions' && typeof value === 'object' && value !== null) {
        ranges.push(...Object.keys(value))
      } else if (key.startsWith('types@')) {
        ranges.push(key.slice('types@'.length))
      }
      return value
    })
  } catch {
    // The compiler reads JSON with comments and errors too.
    return BY_VERSION.test(text) ? [release] : []
  }
  return ranges
}

class CompilerFiles extends Transaction {
  readonly #version: string

  constructor(mounts: ReadonlyMap<string, MemoryFs>, version: string) {
    super(mounts)
    this.#version = version
  }

  override readFile(path: string): Uint8Array {
    const bytes = super.readFile(path)
    if (path.endsWith('/package.json')) {
      this.#checkTypes(path, new TextDecoder().decode(bytes))
    } else if (!NO_CONFIG.test(path)) {
      const text = new TextDecoder().decode(bytes)
      if (PLUGINS.test(text) && TRANSFORM.test(text)) {
        this.problem ??= `${path} configures a transform plugin.`
      } else if (PROFILE.test(text)) {
        this.problem ??= `${path} configures a compiler profile.`
      }
    }
    return bytes
  }

  /** Other declarations can change the output, such as by turning an enum into a const enum. A
   * range only separates the two compilers if it names a major version from one to the other. */
  #checkTypes(path: string, text: string) {
    if (this.#version === release) {
      return
    }
    const [own = 0, other = 0] = [this.#version, release].map((value) =>
      Number(value.slice(0, value.indexOf('.'))),
    )
    const range = typeRanges(text).find((value) =>
      (value.match(MAJOR) ?? []).some((major) => Number(major) >= own && Number(major) <= other),
    )
    if (range !== undefined) {
      this.problem ??= `${path} chooses its types by compiler version (${range}).`
    }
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
      return FALLBACK
    }
    // In a build, -v asks for more output.
    const build = BUILD.test(args[0] ?? '')
    const modes = build ? args.filter((arg) => !VERBOSE.test(arg)) : args
    const query = modes.some((arg) => QUERY.test(arg) || (build && DRY.test(arg)))
    let text = ''
    let changed: boolean
    try {
      const mode = modes.find((arg) => OWN_MODE.test(arg))
      if (mode !== undefined) {
        throw new Error(`tsrs does not handle ${mode}.`)
      }
      if (!loading) {
        log(`Loading tsrs ${release} to compile TypeScript`)
        loading = load()
      }
      const module = await loading
      signal.throwIfAborted()
      const files = new CompilerFiles(mounts, version)
      const decoder = new TextDecoder()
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
      // The guest continues at the next await and may change the same files.
      files.commit()
      ;({ changed } = files)
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      log(`tsc · Running the project's TypeScript ${version} in the guest. ${reason.slice(0, 300)}`)
      if (!query) {
        compilers.add(`the project's TypeScript ${version}`)
      }
      return FALLBACK
    }
    if (!query) {
      log(`tsc · tsrs ${release} compiled ${cwd} in place of TypeScript ${version}`)
      compilers.add(`tsrs ${release} in place of TypeScript ${version}`)
    }
    if (text) {
      const writer = io.stdout.getWriter()
      try {
        await writer.write(text)
      } catch {
        // The reader can close the pipe early. The work is done either way.
      }
      writer.releaseLock()
    }
    return changed ? CHANGED : 0
  }
  return { commands: { [name]: command }, compilers, replace }
}
