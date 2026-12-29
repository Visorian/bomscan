import { parse as parseToml, TomlError } from 'smol-toml'

import { parse } from '../../shared/json.ts'
import { cargoPackages } from './cargo.ts'
import type { DependencyInput } from './dependency-input.ts'
import { dependencyInventory } from './lock-inventory.ts'
import type { PackageSet } from './lock-inventory.ts'
import type { BuildLog, BuildResult } from './messages.ts'
import { resolveRequirements } from './pypi.ts'
import { wheelInventory } from './python-wheels.ts'
import type { WheelScan } from './python-wheels.ts'
import { pythonPackages } from './python.ts'
import type { PythonSet } from './python.ts'

const tomlDecoder = new TextDecoder('utf-8', { fatal: true })

function readToml(path: string, bytes: Uint8Array): unknown {
  try {
    return parseToml(tomlDecoder.decode(bytes))
  } catch (error) {
    // Parser messages include source lines. Report the position without copying project data.
    const position =
      error instanceof TomlError
        ? ` at line ${String(error.line)}, column ${String(error.column)}`
        : ''
    throw new Error(`Could not read ${path}${position}. Check the TOML syntax and encoding.`, {
      cause: error,
    })
  }
}

export async function dependencyBuild(
  input: DependencyInput,
  files: ReadonlyMap<string, Uint8Array>,
  name: string,
  sha: string,
  log: BuildLog,
  pythonVersion = '3.14',
  scanWheels?: WheelScan,
): Promise<Required<Pick<BuildResult, 'outputs' | 'warnings'>>> {
  const bytes = files.get(input)
  if (!bytes) {
    throw new Error(`Missing ${input}.`)
  }
  log(`Reading pinned dependencies from ${input}`, 25)
  let result: PackageSet
  let python: PythonSet | undefined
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
    python = pythonPackages(input, data, undefined, pythonVersion)
    result = python
    if (input === 'requirements.txt') {
      await resolveRequirements(result, pythonVersion, log)
    }
  } else {
    const lock = readToml(input, bytes)
    log(`Parsed ${input}`, 45)
    const manifests = new Map<string, unknown>()
    // Downloads complete out of order. Traverse workspace roots in a stable order.
    const paths = [...files.keys()].filter((path) => path !== input).toSorted()
    for (const path of paths) {
      const file = files.get(path)
      if (file) {
        manifests.set(path, readToml(path, file))
      }
      const done = manifests.size
      if (done % Math.ceil(paths.length / 20) === 0 || done === paths.length) {
        log(
          `Read ${String(done)} / ${String(paths.length)} manifests`,
          45 + (15 * done) / paths.length,
        )
      }
    }
    log(`Following dependencies in ${input}`, 65)
    if (input === 'Cargo.lock') {
      result = cargoPackages(lock, manifests)
    } else {
      python = pythonPackages(input, lock, manifests.get('pyproject.toml'), pythonVersion)
      result = python
    }
  }
  const wheels =
    python && python.packages.length > 0 && scanWheels
      ? await wheelInventory(python, pythonVersion, name, log, scanWheels)
      : undefined
  log('Generating the CycloneDX dependency inventory', 76)
  const inventory = dependencyInventory(input, bytes, name, sha, result)
  log(`Found ${String(inventory.components)} packages from ${input}`, 84)
  const warnings = wheels?.warnings ?? []
  if (!wheels?.inventory) {
    return { outputs: [inventory], warnings }
  }
  if (result.skipped > 0) {
    // The dashboard reads the lock's own gaps only when it is the sole output.
    warnings.push(inventory.scope)
  }
  return { outputs: [wheels.inventory, inventory], warnings }
}
