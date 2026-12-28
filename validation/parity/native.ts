import { execFile } from 'node:child_process'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join, resolve as absolute } from 'node:path'

import { matchPackages } from '../../packages/matching/src/index.ts'
import { coverageOf, coverageText } from '../../shared/coverage.ts'
import { fields, parse, string } from '../../shared/json.ts'
import { embeddedComponents, report } from './comparison.ts'
import type { Project, Result } from './comparison.ts'
import { scan } from './offline.ts'

export async function run(
  cwd: string,
  executable: string,
  args: string[],
  env: Record<string, string> = {},
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    execFile(
      executable,
      args,
      { cwd, timeout: 600000, maxBuffer: 16 * 1024 ** 2, env: { ...process.env, ...env } },
      (error) => {
        if (error) {
          reject(new Error(error.message, { cause: error }))
        } else {
          resolve()
        }
      },
    )
  })
}

async function prepare(project: Project, source: string, dest: string) {
  const { entry, language } = project
  if (language === 'Rust') {
    await copyFile(source, join(dest, entry))
    return 'Native engine on pinned cargo-auditable ELF'
  } else if (language === 'Go') {
    const versions = fields(parse(await readFile('browser/dist/pilot/go-versions.json', 'utf8')))
    await run(
      source,
      'go',
      [
        'build',
        '-trimpath',
        '-buildvcs=false',
        '-o',
        join(dest, 'app'),
        !entry || entry === '.' ? '.' : `./${entry}`,
      ],
      {
        GOOS: 'linux',
        GOARCH: 'amd64',
        CGO_ENABLED: '0',
        GOTOOLCHAIN: `go${string(versions.get('default'))}`,
      },
    )
    return 'Native Linux amd64 executable'
  } else if (language === 'Python') {
    const requirements = join(dest, '..', '..', 'requirements.txt')
    let inputs = ['-r', requirements]
    if (entry === 'uv.lock') {
      await run(source, 'uv', [
        'export',
        '--frozen',
        '--offline',
        '--no-dev',
        '--no-default-groups',
        '--no-emit-project',
        '-o',
        requirements,
      ])
    } else if (entry === 'poetry.lock') {
      // Let uv resolve the project's dependencies against the locked versions.
      await run(source, 'python3', [
        '-I',
        '-c',
        `import sys,tomllib
with open('poetry.lock','rb') as lock, open(sys.argv[1],'w') as pins:
    for pkg in tomllib.load(lock)['package']:
        if 'main' in pkg['groups']:
            print(pkg['name']+'=='+pkg['version'], file=pins)`,
        requirements,
      ])
      inputs = ['-r', 'pyproject.toml', '-c', requirements]
    } else if (entry === 'Pipfile.lock') {
      const lock = fields(parse(await readFile(join(source, entry), 'utf8')))
      const pins = Array.from(fields(lock.get('default')), ([name, value]) => {
        const item = fields(value)
        const marker = string(item.get('markers') ?? '')
        return `${name}${string(item.get('version'))}${marker ? `; ${marker}` : ''}`
      })
      await writeFile(requirements, pins.join('\n'))
    } else {
      inputs = ['-r', entry]
    }
    await run(source, 'uv', [
      'pip',
      'install',
      '--only-binary=:all:',
      '--python',
      '3.14.10',
      '--target',
      join(dest, 'site-packages'),
      ...inputs,
    ])
    return 'Installed wheels on CPython 3.14.10'
  } else if (project.workspace !== undefined || !entry) {
    await run(
      source,
      'pnpm',
      [
        '--filter',
        project.workspace === undefined ? '.' : `./${project.workspace}...`,
        'install',
        '--prod',
        '--ignore-scripts',
        '--ignore-pnpmfile',
        '--frozen-lockfile',
      ],
      { CI: 'true', PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS: 'false' },
    )
    await run(source, 'cp', ['-R', 'node_modules', dest])
    return 'pnpm production installation for Linux amd64'
  }
  await run(source, 'bun', [
    'install',
    ...(project.buildTools === true ? [] : ['--production']),
    '--ignore-scripts',
    '--linker',
    'isolated',
  ])
  await run(source, 'bun', [
    'build',
    entry,
    '--target=node',
    '--sourcemap=linked',
    '--outdir',
    dest,
  ])
  return 'Bun Node bundle with source maps'
}

export async function native(project: Project, source: string, work: string): Promise<Result> {
  const context = join(work, 'context')
  const dest = join(context, 'app')
  const output = join(work, 'output')
  await mkdir(dest, { recursive: true })
  const scope = await prepare(project, source, dest)
  await writeFile(join(context, 'Dockerfile'), 'FROM scratch AS production\nCOPY app/ /app/\n')
  await run(work, absolute('engine/bin/bomscan-engine'), [
    'build',
    '--file',
    'Dockerfile',
    '--target',
    'production',
    '--output',
    output,
    '--cataloger',
    'native',
    '--run-network',
    'none',
    '--id-map',
    'single',
    '--layers',
    'copy',
    context,
  ])
  const receipt = fields(parse(await readFile(join(output, 'receipt.json'), 'utf8')))
  const coverage = coverageOf(receipt.get('coverage'))
  if (!coverage) {
    throw new Error('Missing native coverage')
  }
  const sbom = parse(await readFile(join(output, 'sbom.cdx.json'), 'utf8'))
  const { images, osv, packages } = await scan([sbom], join(work, 'native-db'))
  return {
    ...report([scope, coverageText(coverage)], packages, matchPackages({ images, osv }).findings),
    ...(project.store === undefined ? {} : { embedded: embeddedComponents(sbom) }),
    partial: !coverage.complete,
  }
}
