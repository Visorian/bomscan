import { createKernel } from 'unkernel/web'

import { array, parse } from '../../shared/json.ts'
import { cargoPackages } from './cargo.ts'
import type { DependencyInput } from './dependency-input.ts'
import { dependencyInventory } from './lock-inventory.ts'
import type { PackageSet } from './lock-inventory.ts'
import type { BuildLog, Inventory } from './messages.ts'
import { archives, setup } from './project-script.ts'
import { pythonPackages } from './python.ts'

type Files = ReadonlyMap<string, Uint8Array>

// Use the pinned guest's TOML parser. No repository path, package manager or
// project code runs in the guest. The checkout already verified each input.
async function readToml(files: Files, log: BuildLog) {
  if (!('Suspending' in WebAssembly && 'promising' in WebAssembly)) {
    throw new Error('Reading TOML lockfiles requires a browser with WebAssembly JSPI support.')
  }
  log('Loading the offline TOML reader', 30)
  const inputs = await archives(new Map(), log)
  const paths = [...files.keys()].toSorted()
  for (const [index, path] of paths.entries()) {
    const bytes = files.get(path)
    if (bytes) {
      inputs.writeFile(String(index), bytes)
    }
  }
  const vm = await createKernel({
    kernel: new URL('../unkernel.wasm', location.href).href,
    memoryMiB: 384,
    mounts: { '/archives': { fs: inputs, readOnly: true } },
  })
  try {
    log('Preparing the offline TOML reader', 45)
    const installed = await vm.exec('sh', ['-ec', setup])
    if (installed.exitCode !== 0) {
      throw new Error('Could not prepare the TOML reader.')
    }
    inputs.rm('bun', { force: true })
    inputs.rm('libs', { force: true })
    log('Parsing dependency files', 55)
    const result = await vm.exec(
      '/bin/bun',
      [
        '-e',
        `
      const documents = []
      for (let i = 0; i < Number(process.env.COUNT); i++) {
        const text = await Bun.file('/archives/' + i).text()
        try {
          documents.push(Bun.TOML.parse(text))
        } catch {
          console.error(i)
          process.exit(1)
        }
      }
      console.log(JSON.stringify(documents))
    `,
      ],
      {
        cwd: '/tmp',
        env: { COUNT: String(paths.length), BUN_JSC_useJIT: 'false', BUN_INSTALL_AUTO: 'disable' },
        maxBuffer: 32 * 1024 ** 2,
      },
    )
    if (result.exitCode !== 0) {
      const path = paths[Number(result.stderr.trim() || undefined)]
      throw new Error(
        `Could not read ${path ?? 'dependency files'}. Check the TOML syntax and file sizes.`,
      )
    }
    const documents = array(parse(result.stdout))
    return new Map(paths.map((path, index) => [path, documents[index]]))
  } finally {
    await vm.stop()
  }
}

export async function dependencyBuild(
  input: DependencyInput,
  files: Files,
  name: string,
  sha: string,
  log: BuildLog,
): Promise<Inventory> {
  const bytes = files.get(input)
  if (!bytes) {
    throw new Error(`Missing ${input}.`)
  }
  log(`Reading pinned dependencies from ${input}`, 25)
  let result: PackageSet
  if (input === 'requirements.txt' || input === 'Pipfile.lock') {
    const text = new TextDecoder().decode(bytes)
    let data: unknown = text
    if (input === 'Pipfile.lock') {
      try {
        data = parse(text)
      } catch {
        throw new Error('Could not read Pipfile.lock. Check the JSON syntax.')
      }
    }
    log('Selecting pinned Python dependencies', 60)
    result = pythonPackages(input, data)
  } else {
    const documents = await readToml(files, log)
    const lock = documents.get(input)
    documents.delete(input)
    log(`Following dependencies in ${input}`, 65)
    result =
      input === 'Cargo.lock'
        ? cargoPackages(lock, documents)
        : pythonPackages(input, lock, documents.get('pyproject.toml'))
  }
  log('Generating the CycloneDX dependency inventory', 76)
  const inventory = dependencyInventory(input, bytes, name, sha, result)
  log(`Found ${String(inventory.components)} pinned packages in ${input}`, 84)
  return inventory
}
