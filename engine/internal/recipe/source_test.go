package recipe

import (
	"slices"
	"strings"
	"testing"
)

func TestInspectSource(t *testing.T) {
	tests := []struct {
		name, recipe     string
		images           []string
		goEntry, jsEntry string
	}{
		{
			name: "global defaults and prior stages",
			recipe: `ARG VERSION=2
ARG TOOL="example.org/tools/build:${VERSION}"
FROM --platform=$BUILDPLATFORM $TOOL AS Build
ARG TOOL=unrelated
RUN --mount=type=cache,target=/cache CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w" -o /bin/app ./cmd/server
FROM BUILD AS more
RUN ["esbuild", "./src/app.ts", "--bundle", "--outfile=out.js"]
FROM $TOOL
FROM scratch
COPY --from=more /bin/app /app`,
			images:  []string{"example.org/tools/build:2"},
			goEntry: "./cmd/server",
			jsEntry: "src/app.ts",
		},
		{
			name: "self-named stage still needs its image",
			recipe: `FROM builder AS builder
RUN ["go", "build", "-o=out", "."]
FROM registry.example:5000/org/app:1
RUN npx esbuild --bundle ./web/index.jsx`,
			images:  []string{"builder", "registry.example:5000/org/app:1"},
			goEntry: ".",
			jsEntry: "web/index.jsx",
		},
		{
			name: "multiple possible targets",
			recipe: `FROM scratch
RUN go build ./cmd/one
RUN go build ./cmd/two
RUN esbuild src/one.js src/two.js --outdir=out`,
			images: []string{},
		},
		{
			name:   "dynamic arguments and shell branches",
			recipe: "FROM scratch\nRUN go build $(echo ./cmd/one)\nRUN cd web && esbuild index.ts",
			images: []string{},
		},
		{
			name:   "wildcards and paths outside the source",
			recipe: "FROM scratch\nRUN go build ./...\nRUN esbuild ../outside.ts",
			images: []string{},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := InspectSource(strings.NewReader(test.recipe))
			if err != nil {
				t.Fatal(err)
			}
			if got.Images == nil || !slices.Equal(got.Images, test.images) || got.GoEntry != test.goEntry || got.JSEntry != test.jsEntry {
				t.Fatalf("unexpected recipe: %+v", got)
			}
		})
	}
}

func TestInspectInvalidSource(t *testing.T) {
	for _, recipe := range []string{"ARG TOOL=builder", "FROM one AS", "FROM scratch\nBAD step", "ARG BASE\nFROM $BASE"} {
		if _, err := InspectSource(strings.NewReader(recipe)); err == nil {
			t.Errorf("accepted invalid recipe %q", recipe)
		}
	}
}
