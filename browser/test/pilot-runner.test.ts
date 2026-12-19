import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { joinRunner } from '../pilot/runner.ts'
import { targetFor } from '../pilot/target.ts'

const archiveError = /archive/u

test('only an inferred JavaScript target gets final-stage dependencies', () => {
  const runner = {
    base: 'node:22-alpine',
    apk: ['curl'],
    version: '12.3.4',
    global: true,
    removeNpm: true,
    packages: ['chalk', '@org/package@1.2.3'],
    workdir: '/srv',
    standalone: true,
    overrides: 'pnpm-workspace.yaml',
  }
  const bytes = new TextEncoder().encode(JSON.stringify({ runner }))
  assert.deepEqual(targetFor(new Map(), '', bytes).runner, runner)
  assert.equal(targetFor(new Map(), 'src/index.ts', bytes).runner, undefined)
  assert.equal(targetFor(new Map([['go.mod', new Uint8Array()]]), '', bytes).runner, undefined)
})

test('joining guest archives keeps zero-filled data and rejects malformed boundaries', () => {
  const manifests = new Uint8Array(512 * 6)
  manifests.set(new TextEncoder().encode('package.json'))
  manifests.set(new TextEncoder().encode('00000001000\0'), 124)
  const root = Uint8Array.of(42)
  const joined = joinRunner(manifests, root)
  assert.deepEqual(joined, new Uint8Array([...manifests.subarray(0, 1024), ...root]))
  assert.throws(() => joinRunner(manifests.subarray(0, 1536), root), archiveError)
  manifests[124] = 57
  assert.throws(() => joinRunner(manifests, root), archiveError)
})
