/*
 * Writes OSV records as osv-scanner's offline databases, so a match can run against a fixed set of
 * advisories: `osv-scalibr/<ecosystem>/all.zip` with one JSON file per record, the layout of OSV's
 * own `<ecosystem>/all.zip` exports. Tests and recordings use it to replay advisories that were
 * fetched from api.osv.dev; the app itself matches online.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { crc32 } from 'node:zlib'

import { array, fields, parse, string } from '../shared/json.ts'

const LOCAL_HEADER = 0x04_03_4b_50
const CENTRAL_HEADER = 0x02_01_4b_50
const END_OF_DIRECTORY = 0x06_05_4b_50
const VERSION = 20
const LOCAL_SIZE = 30
const CENTRAL_SIZE = 46
const END_SIZE = 22
const byId = new Intl.Collator('en')

/** An uncompressed zip archive of the given files. */
function storedZip(files: readonly { readonly name: string; readonly data: Buffer }[]): Buffer {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const file of files) {
    const name = Buffer.from(file.name, 'utf8')
    const checksum = crc32(file.data)
    const local = Buffer.alloc(LOCAL_SIZE)
    local.writeUInt32LE(LOCAL_HEADER, 0)
    local.writeUInt16LE(VERSION, 4)
    local.writeUInt32LE(checksum, 14)
    local.writeUInt32LE(file.data.length, 18)
    local.writeUInt32LE(file.data.length, 22)
    local.writeUInt16LE(name.length, 26)
    const central = Buffer.alloc(CENTRAL_SIZE)
    central.writeUInt32LE(CENTRAL_HEADER, 0)
    central.writeUInt16LE(VERSION, 4)
    central.writeUInt16LE(VERSION, 6)
    central.writeUInt32LE(checksum, 16)
    central.writeUInt32LE(file.data.length, 20)
    central.writeUInt32LE(file.data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    locals.push(local, name, file.data)
    centrals.push(central, name)
    offset += LOCAL_SIZE + name.length + file.data.length
  }
  const directory = Buffer.concat(centrals)
  const end = Buffer.alloc(END_SIZE)
  end.writeUInt32LE(END_OF_DIRECTORY, 0)
  end.writeUInt16LE(files.length, 8)
  end.writeUInt16LE(files.length, 10)
  end.writeUInt32LE(directory.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, end])
}

/** An ecosystem without its release: `Alpine:v3.24` is in `Alpine`. */
function baseEcosystem(ecosystem: string): string {
  const colon = ecosystem.indexOf(':')
  return colon === -1 ? ecosystem : ecosystem.slice(0, colon)
}

/** The ecosystems a record affects, without their release. */
function ecosystemsOf(record: unknown): string[] {
  const names = array(fields(record).get('affected') ?? []).map((affected) => {
    return baseEcosystem(
      string(fields(fields(affected).get('package') ?? {}).get('ecosystem') ?? ''),
    )
  })
  return [...new Set(names.filter((name) => name !== ''))]
}

/**
 * Writes the records into `directory` as osv-scanner's offline databases, one per ecosystem. The
 * scanner needs one for each ecosystem it matches, so `ecosystems` get one even without records.
 */
async function writeAdvisoryDatabase(
  directory: string,
  records: readonly unknown[],
  ecosystems: readonly string[],
): Promise<void> {
  const byEcosystem = new Map<string, unknown[]>(ecosystems.map((ecosystem) => [ecosystem, []]))
  for (const record of records) {
    for (const ecosystem of ecosystemsOf(record)) {
      byEcosystem.set(ecosystem, [...(byEcosystem.get(ecosystem) ?? []), record])
    }
  }
  await Promise.all(
    [...byEcosystem].map(async ([ecosystem, entries]) => {
      const target = join(directory, 'osv-scalibr', ecosystem)
      await mkdir(target, { recursive: true })
      const files = entries.map((record) => ({
        data: Buffer.from(JSON.stringify(record), 'utf8'),
        name: `${string(fields(record).get('id'))}.json`,
      }))
      await writeFile(join(target, 'all.zip'), storedZip(files))
    }),
  )
}

/** The advisories of scripts/record-advisories.ts and the ecosystems its inventories need databases for. */
async function recordedAdvisories(): Promise<{ ecosystems: string[]; records: unknown[] }> {
  const recording = new URL('fixtures/osv/advisories.json', import.meta.url)
  const recorded = fields(parse(await readFile(recording, 'utf8')))
  return {
    // The recording has no BellSoft advisories, but the scanner needs a database to match them.
    ecosystems: [
      ...array(recorded.get('ecosystems')).map((name) => string(name)),
      'BellSoft Hardened Containers',
    ],
    records: array(recorded.get('records')),
  }
}

/** The ecosystems of an output's packages, without their release, as the databases are named. */
function ecosystemsIn(output: unknown): string[] {
  const names = array(fields(output).get('results') ?? []).flatMap((result) =>
    array(fields(result).get('packages') ?? []).map((entry) => {
      const ecosystem = fields(fields(entry).get('package')).get('ecosystem')
      return typeof ecosystem === 'string' ? baseEcosystem(ecosystem) : ''
    }),
  )
  return [...new Set(names.filter((name) => name !== ''))].toSorted()
}

/** Every distinct vulnerability record an osv-scanner output carries, by id. */
function recordsOf(output: unknown): unknown[] {
  const records = new Map<string, unknown>()
  for (const result of array(fields(output).get('results') ?? [])) {
    for (const entry of array(fields(result).get('packages') ?? [])) {
      for (const record of array(fields(entry).get('vulnerabilities') ?? [])) {
        records.set(string(fields(record).get('id')), record)
      }
    }
  }
  return [...records.values()].toSorted((left, right) =>
    byId.compare(string(fields(left).get('id')), string(fields(right).get('id'))),
  )
}

export { ecosystemsIn, recordedAdvisories, recordsOf, writeAdvisoryDatabase }
