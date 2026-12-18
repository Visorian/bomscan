package recipe

import (
	"maps"
	"slices"
	"testing"
)

func TestScriptEnvAtInvocation(t *testing.T) {
	t.Setenv("UNSET", "host")
	hints := inspectHints(t, `ARG VERSION="1.2"
ARG TOOL=v${VERSION}
ARG HIDDEN=global
ARG UNSAFE=$UNSET
FROM node AS deps
ENV MODE=deps
FROM deps AS builder
ARG TOOL
ARG UNSAFE
ARG PREFIX=/app
ARG PATH_FROM_IMAGE
ENV PATH_FROM_IMAGE=$PATH_FROM_IMAGE
ENV TARGET=${PREFIX}/${TOOL} PREFIX=/srv
ARG PREFIX=/ignored
ENV URL="postgresql://user:pass@localhost:5432/dummy" EMPTY=""
ENV INVALID=old
ENV INVALID=$UNSET MISSING=${UNSET}/value DYNAMIC="$(echo nope)"
RUN pnpm build:docker
ENV URL=after
FROM node
ENV MODE=runner`)
	want := map[string]string{
		"TOOL": "v1.2", "PREFIX": "/srv", "TARGET": "/app/v1.2",
		"URL": "postgresql://user:pass@localhost:5432/dummy", "EMPTY": "",
	}
	if !maps.Equal(hints.ScriptEnv, want) {
		t.Fatalf("script environment = %v, want %v", hints.ScriptEnv, want)
	}
}

func TestScriptCopiesWithinProject(t *testing.T) {
	hints := inspectHints(t, `FROM node AS deps
WORKDIR /app
COPY . .
COPY deps.txt src/
FROM node AS builder
WORKDIR /app
COPY before.txt src/
COPY . .
COPY docker/proxy.ts ./src
COPY ./docker/tool.js /app/tools/
COPY --from=deps /app/deps.txt src/
COPY --chmod=755 file.txt bin/
COPY *.txt src/
COPY outside.txt /app2/
COPY hidden.txt ../outside
COPY $SOURCE src/
RUN npm ci && npm run build
COPY after.txt src/`)
	want := []ScriptCopy{{Source: "docker/proxy.ts", Path: "src"}, {Source: "docker/tool.js", Path: "tools/"}}
	if !slices.Equal(hints.ScriptCopies, want) {
		t.Fatalf("script copies = %v, want %v", hints.ScriptCopies, want)
	}
}

func TestScriptHintsRequireKnownContext(t *testing.T) {
	for _, commands := range []string{
		"COPY . .\nCOPY one two\nRUN npm run build",
		"WORKDIR /app\nCOPY one two\nRUN npm run build",
		"WORKDIR /app\nCOPY . .\nCOPY one two\nWORKDIR sub\nRUN npm run build",
		"WORKDIR /app\nCOPY . .\nCOPY one two\nENV FOO=bar\nRUN npm run build\nFROM node\nRUN npm run build",
	} {
		hints := inspectHints(t, "FROM node\n"+commands)
		if len(hints.ScriptCopies) != 0 || len(hints.ScriptEnv) != 0 {
			t.Errorf("unexpected script inputs for %q: %+v", commands, hints)
		}
	}
}
