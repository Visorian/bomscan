import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { upgradeAccount } from '../pilot/runtime.ts'
import { targetFor } from '../pilot/target.ts'

test('keeps the builder and Alpine certificate refresh before a nested executable copy', () => {
  const files = new Map([['go.mod', new Uint8Array()]])
  const runtime = {
    builder: 'golang:1.25-alpine',
    builderStage: 1,
    builderCommand: 3,
    workDir: '/src',
    makeTarget: 'service',
    context: true,
    base: 'alpine:3.22',
    binary: '/usr/local/bin/service',
    packages: ['ca-certificates'],
    installBeforeCopy: true,
    updateCertificates: true,
    upgrade: false,
    links: [],
  }
  const hints = new TextEncoder().encode(JSON.stringify({ runtime }))
  assert.deepEqual(targetFor(files, '', hints).runtime, runtime)
})

test('restricts upgrade account creation to a literal unprivileged user and matching group', () => {
  const script = [
    '#!/bin/sh',
    'addgroup -S logger 2>/dev/null',
    'adduser -S -D -H -h /dev/null -s /sbin/nologin -G logger -g logger logger 2>/dev/null',
    '',
    'exit 0',
    '',
  ].join('\n')
  assert.equal(upgradeAccount(script), 'logger')
  assert.equal(upgradeAccount(script.replace('-G logger', '-G root')), undefined)
  assert.equal(upgradeAccount(script.replace('-H', '-u 0')), undefined)
  assert.equal(upgradeAccount(script.replaceAll('logger', '$(whoami)')), undefined)
})
