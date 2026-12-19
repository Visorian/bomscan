import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { makeGoBuild } from '../pilot/go-make.ts'

const direct = 'CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/serve'
const delegated = `export OTHER_TOOL=enabled
ARCH?=amd64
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

const tagged = `export CGO_ENABLED=0
MAIN := .
TAGS := no_template,fast_path
BIN := $(if $(filter $(shell go env GOOS), windows), out/tool.exe, out/tool)
REV := $(shell git rev-parse HEAD)

clear:
\t@echo Output: \${BIN}
\trm -rf out/ cover.out
compile: clear
\t@echo Revision: $(REV)
\tgo build -tags='\${TAGS}' -trimpath -ldflags '-s -w -X "main.version=\${REV}"' -o \${BIN} \${MAIN}
`

test('selects literal tags and the Linux output copied from the build stage', () => {
  const expected = ['build', '-tags=no_template,fast_path', '-trimpath', '-o', 'out/tool', '.']
  assert.deepEqual(makeGoBuild(tagged, 'compile', 'out/tool', new Map()), expected)
  assert.equal(makeGoBuild(tagged, 'compile', 'out/other', new Map()), undefined)
  assert.equal(makeGoBuild(tagged, 'compile', 'out/tool'), undefined)
  const files = new Map([['out/main.go', new Uint8Array()]])
  assert.equal(makeGoBuild(tagged, 'compile', 'out/tool', files), undefined)
})

test('declines dynamic selection, unknown prerequisites and incompatible environments', () => {
  for (const source of [
    `export GOFLAGS=-race\n${tagged}`,
    tagged.replace('export CGO_ENABLED=0', 'ifdef FEATURE\nexport CGO_ENABLED=0\nendif'),
    tagged.replace('shell go env GOOS', 'shell uname'),
    tagged.replace('no_template,fast_path', '$(shell whoami)'),
    tagged.replace('no_template,fast_path', 'flag,-run'),
    tagged.replace('-trimpath', '-trimpath -tags=other'),
    tagged.replace('export CGO_ENABLED=0', 'CGO_ENABLED=0'),
    tagged.replace('export CGO_ENABLED=0', 'export CGO_ENABLED=1'),
    tagged.replace('rm -rf out/ cover.out', 'go generate ./...'),
    tagged.replace('rm -rf out/ cover.out', 'rm -rf ../src/'),
    tagged.replace('compile: clear', 'compile: generate'),
    tagged.replace('@echo Revision: $(REV)', '@echo Revision: $(shell arbitrary)'),
  ]) {
    assert.equal(makeGoBuild(source, 'compile', 'out/tool', new Map()), undefined, source)
  }
})

test('keeps literal tags without trimpath only when no linker expression is dropped', () => {
  const cmd = 'build:\n\tCGO_ENABLED=0 go build -tags=enterprise -o dist/app .\n'
  assert.deepEqual(makeGoBuild(cmd, 'build', 'dist/app'), [
    'build',
    '-tags=enterprise',
    '-o',
    'dist/app',
    '.',
  ])
  assert.equal(makeGoBuild(delegated.replace('-trimpath ', ''), 'serve'), undefined)
})

test('extracts package selection from a quoted list of literal tag groups', () => {
  const recipe = `DB ?= pg mysql\nSRC ?= disk s3\nbuild:\n\tCGO_ENABLED=0 go build -a -o out/tool -ldflags="-s -w -X main.version=\${VERSION}" -tags "$(DB) $(SRC)" ./cmd/tool`
  assert.deepEqual(makeGoBuild(recipe, 'build', 'out/tool'), [
    'build',
    '-tags=pg,mysql,disk,s3',
    '-o',
    'out/tool',
    './cmd/tool',
  ])
  for (const override of ['override DB=enterprise', '  DB := enterprise', 'undefine SRC']) {
    assert.equal(makeGoBuild(`${recipe}\n${override}`, 'build', 'out/tool'), undefined)
  }
  for (const bad of ['$(shell arbitrary)', 'pg -race', 'pg;cmd']) {
    assert.equal(makeGoBuild(recipe.replace('pg mysql', bad), 'build', 'out/tool'), undefined)
  }
})

test('matches omitted root package and validated architecture-specific linker settings', () => {
  const root =
    'build:\n\tCGO_ENABLED=0 go build -a --trimpath --installsuffix cgo --ldflags="-s" -o tool'
  assert.deepEqual(makeGoBuild(root, 'build', 'tool'), ['build', '-trimpath', '-o', 'tool', '.'])
  for (const flags of ['-s-w', '-X', '-s -tags db', '-X main.version=dev -race']) {
    assert.equal(makeGoBuild(root.replace('"-s"', `"${flags}"`), 'build', 'tool'), undefined)
  }
  const arch = `LDFLAGS=-ldflags "-X \${PREFIX}.version=\${VERSION}"\nbuild.amd64:\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \${LDFLAGS} -o bin/tool example.org/app/cmd/tool`
  assert.deepEqual(makeGoBuild(arch, 'build.amd64', 'bin/tool'), [
    'build',
    '-o',
    'bin/tool',
    'example.org/app/cmd/tool',
  ])
  assert.equal(makeGoBuild(arch.replace('-ldflags', '-tags'), 'build.amd64', 'bin/tool'), undefined)
})

test('accepts a default root build only for the selected module and an unambiguous default goal', () => {
  const sources = new Map([['go.mod', new TextEncoder().encode('module example.org/tool\n')]])
  const recipe =
    'GO_OS := $(shell go env GOOS)\nifdef GOTAGS\nBUILDTAGS=-tags "$(GOTAGS)"\nendif\nLDFLAGS=--ldflags "-s -X main.version=$(TAG)"\n.PHONY: tool\ntool:\nifeq ($(GO_OS),windows)\n\tgo run resource.go\nendif\n\tgo build -v $(LDFLAGS) $(BUILDTAGS) $(BUILD_ARGS)\n'
  assert.deepEqual(makeGoBuild(recipe, 'tool', 'tool', sources, true), ['build', '-o', 'tool', '.'])
  for (const other of [
    'other:\n',
    'other group:\n',
    'GO_OS := windows\n',
    'CGO_ENABLED=1\n',
    'unexport CGO_ENABLED\n',
    'GOTAGS=mobile\n',
    'BUILD_ARGS=-tags=other\n',
    '.DEFAULT_GOAL := other\n',
  ]) {
    assert.equal(makeGoBuild(other + recipe, 'tool', 'tool', sources, true), undefined)
  }
  assert.equal(makeGoBuild(recipe, 'tool', 'other', sources, true), undefined)
})

const multilineMakefile = `NAME := cli
VERSION ?= v0.60.0
PACKAGE := example.org/org/$(NAME)
OUTPUT_BIN ?= execs/\${NAME}
GO_FLAGS ?=
GO_TAGS\t?= netgo
CGO_ENABLED ?=0
GIT_REV ?= $(shell git rev-parse --short HEAD)
ifeq ($(shell uname), Darwin)
DATE ?= $(shell date -r 0)
else
DATE ?= $(shell date -u)
endif

build: ## Builds the CLI
\t@CGO_ENABLED=\${CGO_ENABLED} go build \${GO_FLAGS} \\
\t-ldflags "-w -s -X \${PACKAGE}/cmd.version=\${VERSION} -X \${PACKAGE}/cmd.commit=\${GIT_REV} -X \${PACKAGE}/cmd.date=\${DATE}" \\
\t-a -tags=\${GO_TAGS} -o \${OUTPUT_BIN} main.go
`

test('resolves multiline recipes, rule comments, nested literal vars and space-separated linker flags', () => {
  assert.deepEqual(makeGoBuild(multilineMakefile, 'build', 'execs/cli'), [
    'build',
    '-tags=netgo',
    '-o',
    'execs/cli',
    'main.go',
  ])
  for (const mutated of [
    `${multilineMakefile}GO_FLAGS += -tags=enterprise\n`,
    `${multilineMakefile}NAME := other\n`,
    multilineMakefile.replace('GO_FLAGS ?=', 'GO_FLAGS ?= -race'),
    multilineMakefile.replace('GO_TAGS\t?= netgo', 'GO_TAGS := $(LATER)\nLATER := netgo'),
    multilineMakefile.replace('GO_TAGS\t?= netgo', 'GO_TAGS = $(A)\nA = $(B)$(B)\nB = netgo'),
    multilineMakefile.replace('-w -s', '-w -race'),
    multilineMakefile.replace('-ldflags "-w -s', '-ldflags "$(UNVERIFIED)'),
  ]) {
    assert.equal(makeGoBuild(mutated, 'build', 'execs/cli'), undefined, mutated)
  }
})

test('declines Make selections that can change with inherited or delegated values', () => {
  for (const source of [
    'GOARCH ?= arm64\napp:\n\tCGO_ENABLED=0 go build -tags=$(GOARCH) -o app .',
    'GOOS ?= darwin\napp:\n\tCGO_ENABLED=0 go build -tags=$(GOOS) -o app .',
    'SELECT ?= cli\nSELECTED ?= ./cmd/$(SELECT)\napp:\n\tSELECT=alt $(MAKE) build\nbuild:\n\tCGO_ENABLED=0 go build -o app $(SELECTED)',
  ]) {
    assert.equal(makeGoBuild(source, 'app'), undefined, source)
  }
})
