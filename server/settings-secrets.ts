import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

import { fields, parse, string } from '../shared/json.ts'

const KEY_BYTES = 32
const IV_BYTES = 12
const PRIVATE_FILE = 0o600
const PRIVATE_DIRECTORY = 0o700

/** The saved credentials, which only the server reads and never sends. */
export interface SettingsSecrets {
  readonly privateKey: string | null
  readonly clientSecret: string | null
  readonly personalAccessToken: string | null
}

/** The key that encrypts saved credentials: `settings.key` in `directory`, created on first use. */
export async function encryptionKey(directory: string): Promise<Buffer> {
  await mkdir(directory, { mode: PRIVATE_DIRECTORY, recursive: true })
  await chmod(directory, PRIVATE_DIRECTORY)
  const path = join(directory, 'settings.key')
  try {
    await writeFile(path, randomBytes(KEY_BYTES), { flag: 'wx', mode: PRIVATE_FILE })
  } catch (error) {
    if (!(error instanceof Error) || !('code' in error) || error.code !== 'EEXIST') {
      throw error
    }
  }
  // Only the server user may read the key, also when it was created or copied with other modes.
  await chmod(path, PRIVATE_FILE)
  const key = await readFile(path)
  if (key.length !== KEY_BYTES) {
    throw new Error(`${path} is not a settings key. Restore it, or remove it with the database.`)
  }
  return key
}

export function encryptSecrets(secrets: SettingsSecrets, key: Buffer): string {
  const iv = randomBytes(IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const data = Buffer.concat([cipher.update(JSON.stringify(secrets), 'utf8'), cipher.final()])
  return JSON.stringify({
    data: data.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  })
}

function secret(value: unknown): string | null {
  return value === null ? null : string(value)
}

export function decryptSecrets(encoded: string, key: Buffer): SettingsSecrets {
  const envelope = fields(parse(encoded))
  const decipher = createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(string(envelope.get('iv')), 'base64'),
  )
  decipher.setAuthTag(Buffer.from(string(envelope.get('tag')), 'base64'))
  const encrypted = Buffer.from(string(envelope.get('data')), 'base64')
  const secrets = fields(
    parse(Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8')),
  )
  return {
    clientSecret: secret(secrets.get('clientSecret')),
    personalAccessToken: secret(secrets.get('personalAccessToken')),
    privateKey: secret(secrets.get('privateKey')),
  }
}
