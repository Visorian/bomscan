import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { compileGo } from '../pilot/go-build.ts'
import type { Job } from '../pilot/go-build.ts'

const missingArchive = /main needs missing input \/w\/b002\/_pkg_\.a/u

test('reports the consumer of a missing import before loading the Go tools', async () => {
  const jobs: Job[] = [
    {
      id: '/w/b001/_pkg_.a',
      pkg: 'main',
      files: ['/s/main.go', '/w/b002/_pkg_.a'],
      args: [],
      inject: {},
    },
    { id: '/w/b001/exe/a.out', pkg: 'link', files: ['/w/b001/_pkg_.a'], args: [], inject: {} },
  ]
  const files = new Map([['/s/main.go', new TextEncoder().encode('package main')]])
  await assert.rejects(
    compileGo(jobs, files, () => assert.fail('Unexpected tool download')),
    missingArchive,
  )
})
