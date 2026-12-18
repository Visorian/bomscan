/*
 * Ask the same Go SDK that builds the Wasm tools for its compiler commands. Never execute
 * the dry run as shell code. Ship only those commands and the Go SDK files they read.
 */
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { gzipSync, zstdDecompressSync } from 'node:zlib'

import { fields, parse, string } from '../../shared/json.ts'
import type { Job } from '../pilot/go-build.ts'
import type { ArchiveFile } from '../pilot/inputs.ts'
import { loadArchive, mailpitUI, sources, vendors } from '../pilot/inputs.ts'

type Project = keyof typeof vendors

const INCLUDE = /^\s*#\s*include\s+"(?<name>[^"]+)"/gmu
const TOOL = /^(?:GOROOT='' )?\/g\/pkg\/tool\/\w+\/(?<cmd>(?:asm|compile|link) .+)$/u
const INTERNAL = ' # internal'
const SKIP = /^(?:$|#|mkdir -p |mv |rm -rf )/u

/** Write inputs to a fresh temporary tree used only during package resolution. */
function unpack(files: Map<string, ArchiveFile>, dir: string): void {
  for (const [name, file] of files) {
    const path = join(dir, name)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, file.data, { flag: 'wx', mode: file.executable ? 0o755 : 0o644 })
  }
}

/** Run Go's planner offline. Pinned dependencies have already been placed under vendor/. */
export function planCommands(project: Project, dir: string, root: string): Job[] {
  const version =
    project === 'coredns'
      ? 'github.com/coredns/coredns/coremain.GitCommit=v1.15.0'
      : 'github.com/axllent/mailpit/config.Version=v1.34.0'
  const result = spawnSync(
    join(root, 'bin/go'),
    [
      'build',
      '-a',
      '-n',
      '-p=1',
      '-mod=vendor',
      '-buildvcs=false',
      '-trimpath',
      '-gcflags=all=-N -l -dwarf=false',
      // The dry run only supplies a placeholder ID. The worker does not run go tool buildid -w.
      `-ldflags=-s -w -buildid= -X ${version}`,
      ...(project === 'coredns' ? ['-tags=grpcnotrace'] : []),
      '.',
    ],
    {
      cwd: dir,
      env: {
        // Match the worker and avoid the host CPU count in compiler arguments.
        GOMAXPROCS: '1',
        PATH: process.env['PATH'],
        HOME: dirname(dir),
        GOOS: 'linux',
        GOARCH: 'amd64',
        CGO_ENABLED: '0',
        GOENV: 'off',
        GOWORK: 'off',
        GOTOOLCHAIN: 'local',
        GOTELEMETRY: 'off',
        GOPROXY: 'off',
        GOSUMDB: 'off',
      },
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    },
  )
  if (result.status !== 0) {
    throw result.error ?? new Error(`Go dry run failed for ${project}. ${result.stderr}`)
  }
  const trace = result.stderr.replaceAll(root, '/g').replaceAll(dir, '/s').replaceAll('$WORK', '/w')
  return jobsFor(trace, root, dir)
}

function diskPath(path: string, root: string, dir: string): string {
  if (path.startsWith('/g/')) {
    return join(root, path.slice(3))
  }
  if (path.startsWith('/s/')) {
    return join(dir, path.slice(3))
  }
  throw new Error(`Unrecognized Go input path ${path}`)
}

/** Assembly can read the local package's headers and GOROOT/pkg/include. */
function headers(path: string, files: Set<string>, root: string, dir: string): void {
  const asm = readFileSync(diskPath(path, root, dir), 'utf8')
  for (const match of asm.matchAll(INCLUDE)) {
    const name = string(match.groups?.['name'])
    // The Go compiler generates this header.
    if (name === 'go_asm.h') {
      continue
    }
    const local = join(dirname(path), name)
    const header = existsSync(diskPath(local, root, dir)) ? local : join('/g/pkg/include', name)
    if (!files.has(header)) {
      files.add(header)
      headers(header, files, root, dir)
    }
  }
}

/** Go terminates embedcfg with }EOF on one line. Keep the closing brace. */
function config(lines: IterableIterator<string>, files: Set<string>, path: string): string {
  let data = ''
  for (const line of lines) {
    if (line.endsWith('EOF')) {
      data += line.slice(0, -3)
      if (path.endsWith('/embedcfg')) {
        for (const file of fields(fields(parse(data)).get('Files')).values()) {
          files.add(string(file))
        }
      }
      return data
    }
    if (line.startsWith('packagefile ')) {
      files.add(line.slice(line.lastIndexOf('=') + 1))
    }
    data += `${line}\n`
  }
  throw new Error(`Unterminated Go configuration ${path}`)
}

function jobsFor(trace: string, root: string, dir: string): Job[] {
  const jobs: Job[] = []
  const lines = trace.split('\n').values()
  let cwd = '/s'
  let args: Job['args'] = []
  let inject: Job['inject'] = {}
  let pkg = ''
  const files = new Set<string>()
  for (const raw of lines) {
    if (SKIP.test(raw)) {
      continue
    }
    const line = raw.endsWith(INTERNAL) ? raw.slice(0, -INTERNAL.length) : raw
    if (line.startsWith('cd ')) {
      cwd = line === 'cd .' ? '/s' : line.slice(3)
    } else if (line.startsWith('cat >')) {
      const path = line.slice(5, line.indexOf(' <<'))
      inject[path] = config(lines, files, path)
    } else if (line.startsWith('echo ')) {
      inject[line.slice(line.indexOf('> ') + 2)] = ''
    } else if (line.startsWith('cp /g/')) {
      const [, src, dest] = line.split(' ')
      inject[string(dest)] = readFileSync(diskPath(string(src), root, dir), 'utf8')
    } else if (line.startsWith('go tool buildid -w ')) {
      // The dry run identifies each completed archive and the final executable here.
      if (!pkg) {
        throw new Error(`Missing package for ${line}`)
      }
      jobs.push({
        id: line.slice('go tool buildid -w '.length),
        pkg,
        args,
        inject,
        files: [...files],
      })
      files.clear()
      inject = {}
      args = []
      pkg = ''
    } else {
      const command = line.startsWith('go tool pack ')
        ? line.slice(8)
        : TOOL.exec(line)?.groups?.['cmd']
      if (command === undefined) {
        throw new Error(`Unsupported Go dry-run command ${line}`)
      }
      // After replacing the three roots, only -trimpath values contain shell metacharacters.
      const directory = cwd
      const argv = command.split(' ').map((word) => {
        const value = word.startsWith('"') ? string(parse(word)) : word
        if (!value.endsWith('.s') && !value.endsWith('.go')) {
          return value
        }
        const path = value.startsWith('./') ? join(directory, value) : value
        if (path.endsWith('.s') && !files.has(path)) {
          headers(path, files, root, dir)
        }
        files.add(path)
        return path
      })
      if (argv[0] === 'compile') {
        pkg = string(argv[argv.indexOf('-p') + 1])
      }
      if (argv[0] === 'link') {
        pkg = 'link'
      }
      args.push([cwd, argv])
    }
  }
  if (jobs.at(-1)?.pkg !== 'link') {
    throw new Error('Go dry run ended before the link step.')
  }
  return jobs
}

const decompress = async (data: Uint8Array): Promise<Uint8Array> => zstdDecompressSync(data)

async function projectPlan(project: Project, temp: string, root: string): Promise<Job[]> {
  const dir = join(temp, project)
  const [src, vendor, ui] = await Promise.all([
    loadArchive(sources[project], decompress),
    loadArchive(vendors[project], decompress),
    project === 'mailpit' ? loadArchive(mailpitUI, decompress) : null,
  ])
  unpack(src, dir)
  unpack(vendor, join(dir, 'vendor'))
  if (ui) {
    unpack(ui, join(dir, 'server/ui/dist'))
  }
  return planCommands(project, dir, root)
}

export async function generatePlans(out: string, root: string): Promise<void> {
  const temp = realpathSync(mkdtempSync('/tmp/bomscan-go-plan.'))
  try {
    const coredns = await projectPlan('coredns', temp, root)
    const mailpit = await projectPlan('mailpit', temp, root)
    const std = new Map<string, string>()
    for (const job of [...coredns, ...mailpit]) {
      for (const path of job.files) {
        if (path.startsWith('/g/') && !std.has(path)) {
          std.set(path, readFileSync(join(root, path.slice(3))).toString('base64'))
        }
      }
    }
    writeFileSync(join(out, 'coredns.json'), JSON.stringify(coredns))
    writeFileSync(join(out, 'mailpit.json'), JSON.stringify(mailpit))
    writeFileSync(join(out, 'std.json.gz'), gzipSync(JSON.stringify(Object.fromEntries(std))))
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}
