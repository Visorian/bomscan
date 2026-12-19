import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { makeGoBuild } from '../pilot/go-make.ts'

const direct = 'CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/serve'
const delegated = `ARCH?=amd64
OS ?= linux
BIN ?= default
DIR ?= out
serve:
\tDIR=. BIN=$@ $(MAKE) binary
.PHONY: binary
binary: $(SOURCES)
\t@mkdir -p $(DIR)
\tGOARCH=$(ARCH) GOOS=$(OS) CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "$(FLAGS)" -o "$(DIR)/$(BIN)" example.org/app/cmd/serve
`

test('resolves direct and delegated Make targets without evaluating linker variables', () => {
  assert.deepEqual(makeGoBuild(`serve:\n\t@${direct}\n`, 'serve'), [
    'build',
    '-trimpath',
    '-o',
    'serve',
    './cmd/serve',
  ])
  assert.deepEqual(makeGoBuild(delegated, 'serve'), [
    'build',
    '-mod=readonly',
    '-trimpath',
    '-o',
    './serve',
    'example.org/app/cmd/serve',
  ])
})

test('declines ambiguous recipes and unsupported command expansion', () => {
  for (const source of [
    `${delegated}serve:\n\t$(MAKE) other\n`,
    `${delegated}binary other:\n\techo duplicate\n`,
    `ifdef ENABLE\n${delegated}endif\n`,
    `${delegated}ifdef ENABLE\n\trm serve\nendif\n`,
    `include local.mk\n${delegated}`,
    `${delegated}ARCH := arm64\n`,
    delegated.replace('$(MAKE) binary', '$(MAKE) serve'),
    delegated.replace('DIR=.', 'DIR=../escape'),
    delegated.replace('BIN=$@', 'BIN=wrong-command'),
    delegated.replace('BIN=$@', 'BIN=$(shell whoami)'),
    delegated.replace('$(FLAGS)', '`whoami`'),
    delegated.replace('amd64', 'arm64'),
    delegated.replace('$(DIR)/$(BIN)', '$(UNKNOWN)/tool'),
    delegated.replace('@mkdir', 'echo unsafe\n\t@mkdir'),
    delegated.replace('-trimpath', '-race'),
    delegated.replace('CGO_ENABLED=0', 'CGO_ENABLED=1'),
    delegated.replace('CGO_ENABLED=0', ''),
    delegated.replace(' -o ', ' -o extra -o '),
    delegated.replace('example.org/app/cmd/serve', './cmd/...'),
    delegated.replace('example.org/app/cmd/serve', './cmd/a ./cmd/b'),
    `${delegated.trimEnd()} && echo unexpected`,
    `${delegated.trimEnd()}\n\t${direct}`,
  ]) {
    assert.equal(makeGoBuild(source, 'serve'), undefined, source)
  }
})
