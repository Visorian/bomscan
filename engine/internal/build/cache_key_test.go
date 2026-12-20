package build

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// TestCacheKeysStayStable pins the base key and the snapshot keys of fixed
// inputs to the values the engine computed before its cache-key markers moved
// into one constant block. A change to these values invalidates every existing
// engine cache, so update them only together with a deliberate marker bump.
func TestCacheKeysStayStable(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader(`FROM scratch AS builder
FROM scratch AS production
ARG VERSION=1
ENV MODE=release
COPY --from=builder --chown=10001 /out /app
USER app
COPY --from=builder --chown=nobody /out/a /a
COPY --from=builder --chown=nobody /out/b /b
RUN make install
RUN go build ./...
RUN make check
`))
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{
		options: Options{
			Cache:    t.TempDir(),
			Platform: v1.Platform{OS: "linux", Architecture: "amd64"},
		},
		recipe:        parsed,
		warmCheckOnly: true,
		global:        map[string]string{},
		states:        make([]state, len(parsed.Stages)),
		log:           &syncWriter{w: io.Discard},
	}

	base, _, _, err := e.resolveExternalBaseUncached(t.Context(), "scratch")
	if !errors.Is(err, errWarmMiss) {
		t.Fatalf("resolve scratch base in an empty cache: %v", err)
	}
	if want := "a4dcd5d7ee4b00846b8378dab5c051e4a0b2de9040e9b6ea40b07778cd152f66"; base.Key != want {
		t.Errorf("base key = %s, want %s", base.Key, want)
	}
	e.states[0] = base

	commands := parsed.Stages[1].Commands
	lex := shell.NewLex(parsed.EscapeToken)
	s := clone(base)
	steps := []struct {
		name         string
		trailingCopy bool
		goStubID     string
		noShims      bool
		want         string
	}{
		{name: "ARG", want: "cd774105f03ced91bed54c531507d82726e72f1bdfee79dec5d5fc0e485f52ae"},
		{name: "ENV", want: "06b7548dff5ee994b25a3f09ab223edd84b00d2d299199fe4f87bf10c166243d"},
		{name: "COPY --chown without group", want: "fdc8b43ad15c39c665a0c9b63473700f8f738b84a18d63802e63280ceba77f92"},
		{name: "USER without group", want: "9224288d7dd6e00c217d52608037f54c8aff69908b204fa90fd2c33fb82e255d"},
		{name: "COPY --chown with primary group", want: "6ae84d6c18480be501bee6cb247d92f5bc10bfa12d5ea48bb8f8d010f7a85c9c"},
		{name: "trailing COPY --chown", trailingCopy: true, want: "b7e02f49e16d416ded9190b39032edaa6de2eb6ba8f8584712d98ab018739fab"},
		{name: "RUN with shims", want: "d7ff7802557e3f4feeac4b77c48104c9d5339f2330408582cf57e3aa383ccf5b"},
		{name: "RUN with Go stub", goStubID: shim.RunID(1, 7), want: "af050bed262b1095a8d795da45f89322b74a0776d49aa05451b60bab43397285"},
		{name: "RUN without shims", noShims: true, want: "5221a2f35824d07c5dfeebffaa8d8c202b4c07a53e2a7f8d156f18c2903993f7"},
	}
	if len(steps) != len(commands) {
		t.Fatalf("%d steps for %d commands", len(steps), len(commands))
	}
	for i, step := range steps {
		e.options.NoShims = step.noShims
		if step.goStubID != "" {
			// The last RUN is eligible for the shim even in a Node-only image.
			// Reuse the pre-upgrade key unless a Go toolchain might be on PATH.
			layer := t.TempDir()
			s.Layers = []string{layer}
			const oldKey = "313f3eac7f209c2a5a1b43cab063896b1efc9dee793c855ce1034fb25eb2bcab"
			plain, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], false, step.goStubID, true)
			if !errors.Is(err, errWarmMiss) || plain.Key != oldKey {
				t.Errorf("RUN without Go lost its existing snapshot key: %s (%v)", plain.Key, err)
			}
			if err := os.Mkdir(filepath.Join(layer, "bin"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(layer, "bin", "go"), nil, 0755); err != nil {
				t.Fatal(err)
			}
		}
		next, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], step.trailingCopy, step.goStubID, true)
		if err != nil && !errors.Is(err, errWarmMiss) {
			t.Fatalf("%s: %v", step.name, err)
		}
		if next.Key != step.want {
			t.Errorf("%s: snapshot key = %s, want %s", step.name, next.Key, step.want)
		}
		if step.goStubID != "" {
			// Moving this RUN to a different stage changes the recipe path in
			// the ELF, even if the command and its parent snapshot are identical.
			moved, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], step.trailingCopy, shim.RunID(2, i), true)
			if !errors.Is(err, errWarmMiss) {
				t.Fatalf("moved %s: %v", step.name, err)
			}
			if moved.Key == next.Key {
				t.Fatal("identical commands from different stages share a Go stub snapshot")
			}
		}
		s = next
	}
}

func TestGoStubCachePathAcrossLayers(t *testing.T) {
	upper, lower := t.TempDir(), t.TempDir()
	s := state{Layers: []string{upper, lower}}
	s.Config.Env = []string{"PATH=/tools/bin"}
	if err := os.MkdirAll(filepath.Join(lower, "tools/bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if mayHaveGo(s) {
		t.Fatal("no layer supplies a Go toolchain")
	}
	if err := os.WriteFile(filepath.Join(lower, "tools/bin/go"), nil, 0755); err != nil {
		t.Fatal(err)
	}
	if !mayHaveGo(s) {
		t.Fatal("missed Go in a lower layer")
	}
	s.Config.Env = []string{"PATH=/bin"}
	if mayHaveGo(s) {
		t.Fatal("Go outside PATH should not invalidate the snapshot")
	}
	if err := os.Symlink("/tools/bin", filepath.Join(upper, "bin")); err != nil {
		t.Fatal(err)
	}
	if !mayHaveGo(s) {
		t.Fatal("a symlink in one layer can point to Go in another")
	}
	s.Layers = []string{filepath.Join(upper, "missing")}
	if !mayHaveGo(s) {
		t.Fatal("an unreadable layer cannot prove Go is absent")
	}
}
