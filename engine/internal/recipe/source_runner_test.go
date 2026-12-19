package recipe

import (
	"reflect"
	"strings"
	"testing"
)

func TestInspectRunnerInstall(t *testing.T) {
	const input = `ARG BASE=22-alpine
ARG TOOL=12.2.1
ARG VERSION=2.1.0
FROM node:22 AS build
RUN pnpm add build-only
FROM node:${BASE}
ARG TOOL
ARG VERSION
WORKDIR /srv
RUN apk --no-cache add curl && npm install -g pnpm@${TOOL}
RUN echo '{}' > package.json
RUN pnpm add chalk "@example/client@${VERSION}"
COPY --from=build /out/.next/standalone /srv/
`
	want := &RunnerPnpm{
		Base: "node:22-alpine", Version: "12.2.1", Global: true, WorkDir: "/srv",
		Packages: []string{"chalk", "@example/client@2.1.0"}, APK: []string{"curl"}, Standalone: true,
	}
	if got := inspectHints(t, input).Runner; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"wrong platform", "22-alpine", "22-bookworm"},
		{"undeclared argument", "ARG VERSION\n", ""},
		{"floating tool", "12.2.1", "latest"},
		{"unsupported apk", "--no-cache add", "add --allow-untrusted"},
		{"multiple apk installs", "apk --no-cache", "apk add tar && apk --no-cache"},
		{"populated project", "echo '{}' > package.json", "echo '{\"name\":\"other\"}' > package.json"},
		{"quoted redirect", "> package.json", "'>' package.json"},
		{"option injection", "chalk", "--config.registry=other"},
		{"custom registry", "RUN pnpm add chalk", "ENV NPM_CONFIG_REGISTRY=https://other.invalid\nRUN pnpm add chalk"},
		{"nonregistry install", "chalk", "file:../project"},
		{"unknown setup", "echo '{}'", "customize && echo '{}'"},
		{"second install", "pnpm add chalk", "pnpm add first && pnpm add chalk"},
		{"later mutation", "COPY --from=build", "RUN rm -rf node_modules\nCOPY --from=build"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectHints(t, strings.Replace(input, tc.from, tc.to, 1)).Runner
			if got != nil {
				t.Fatalf("accepted unsupported install %+v", got)
			}
		})
	}
}

func TestRunnerNpmRemoval(t *testing.T) {
	const input = `FROM node:alpine
WORKDIR /app
RUN npm install -g pnpm@12.0.0 && rm -rf /usr/local/bin/npm /usr/local/bin/npx
RUN echo {} > package.json && pnpm add example
`
	if got := inspectHints(t, input).Runner; got == nil || got.RemoveNpm {
		t.Fatalf("removing executable links should keep the npm package, got %+v", got)
	}
	remove := strings.Replace(input, "rm -rf", "rm -rf /usr/local/lib/node_modules/npm", 1)
	if got := inspectHints(t, remove).Runner; got == nil || !got.RemoveNpm {
		t.Fatalf("expected removal of the npm package, got %+v", got)
	}
}

func TestRunnerWorkspaceRequiresOverridesExtraction(t *testing.T) {
	const input = `FROM node:alpine
WORKDIR /opt/service
RUN npm install --global pnpm@12.0.0 && echo {} > package.json
COPY policy/pnpm-workspace.yaml /tmp/workspace
RUN printf "allowBuilds:\n  another: false\n" > pnpm-workspace.yaml \
    && awk '/^overrides:/{enabled=1;print;next} enabled&&/^[^ #]/{enabled=0} enabled' /tmp/workspace >> pnpm-workspace.yaml \
    && rm /tmp/workspace
RUN pnpm add tool
`
	got := inspectHints(t, input).Runner
	if got == nil || got.Overrides != "policy/pnpm-workspace.yaml" || got.Standalone {
		t.Fatalf("unexpected runner %+v", got)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"different selector", "/^overrides:/", "/^settings:/"},
		{"other source", "/tmp/workspace >>", "/tmp/other >>"},
		{"other destination", ">> pnpm-workspace.yaml", ">> ignored.yaml"},
		{"other settings", "allowBuilds:", "overrides:"},
		{"nested settings", "  another: false", "  {registry: example}: false"},
		{"missing copy", "COPY policy/pnpm-workspace.yaml /tmp/workspace", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectHints(t, strings.Replace(input, tc.from, tc.to, 1)).Runner
			if got != nil {
				t.Fatalf("accepted unrelated configuration %+v", got)
			}
		})
	}
}

func TestInspectStandaloneRunner(t *testing.T) {
	const input = `FROM node:24-slim AS build
WORKDIR /workspace
COPY . .
RUN if [ "$CI" != "true" ]; then corepack enable && corepack prepare pnpm@latest --activate && pnpm install --frozen-lockfile && pnpm run build; fi
FROM node:24-alpine
WORKDIR /srv
COPY --link --chown=1000:1000 /public ./public/
COPY --link --chmod=755 start.sh /usr/local/bin/
COPY --link --from=build --chown=1000:1000 /workspace/.next/standalone/ ./
COPY --link --from=build /workspace/.next/static/ ./.next/static
RUN apk add --no-cache curl
`
	want := &RunnerPnpm{
		Base: "node:24-alpine", Version: "latest", Packages: []string{}, WorkDir: "/srv",
		APK: []string{"curl"}, Standalone: true,
	}
	if got := inspectHints(t, input).Runner; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"missing copy", ".next/standalone/", ".next/cache/"},
		{"other origin", "--from=build", "--from=other"},
		{"wrong path", "/workspace/.next/standalone/", "/other/.next/standalone/"},
		{"other destination", "standalone/ ./", "standalone/ /elsewhere"},
		{"tool substitution", "pnpm@latest", "pnpm@$TOOL"},
		{"other package manager", "pnpm install", "npm install"},
		{"manifest overwrite", "/public ./public/", "package.json ./"},
		{"unrelated setup", "apk add", "pnpm add other && apk add"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := inspectHints(t, strings.Replace(input, tc.from, tc.to, 1)).Runner; got != nil {
				t.Fatalf("unexpected runner %+v", got)
			}
		})
	}
}
