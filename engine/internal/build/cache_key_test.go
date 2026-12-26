package build

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

func TestBoundedBuildsShareNoCache(t *testing.T) {
	keys := func(bounded bool) (base, mount string) {
		e := &engine{options: Options{Cache: t.TempDir(), IDMap: kernel.MapSingle, RunNetwork: kernel.NetworkNone, Bounded: bounded}, warmCheckOnly: true}
		s, _, _, err := e.resolveExternalBaseUncached(t.Context(), "scratch")
		if !errors.Is(err, errWarmMiss) {
			t.Fatalf("resolve scratch base in an empty cache: %v", err)
		}
		return s.Key, e.cacheMountID(&instructions.Mount{CacheID: "/cache"})
	}
	base, mount := keys(false)
	boundedBase, boundedMount := keys(true)
	if base == boundedBase || mount == boundedMount {
		t.Fatalf("bounded builds reuse base %t, cache mount %t", base == boundedBase, mount == boundedMount)
	}
}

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
			IDMap:    kernel.MapHelpers, RunNetwork: kernel.NetworkHost,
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
		{name: "COPY --chown without group", want: "adf3df5c9617c7dba5c4f8bd12d175915a6dfa785874ef3e0a1c91cf7aff43f6"},
		{name: "USER without group", want: "848d8b02f62c203508de4968423d28777cd5ca6e2a157fd2e48c770f07f5def1"},
		{name: "COPY --chown with primary group", want: "4b0def25f07cebce0e6f0a16c20cbee70d1a69848794d19345852df3446fe26d"},
		{name: "trailing COPY --chown", trailingCopy: true, want: "aa98bfaebc221aa7350b5c8b94ad6fedf235905438e94a90a9b85e8aa17e38a2"},
		{name: "RUN with shims", want: "f2d01e28c05d7b8fe07dcf88812aa2fe00ee40bd8fe61e32b4d404b2da52ce7c"},
		{name: "RUN with Go stub", goStubID: shim.RunID(1, 7), want: "c5edb788e7c05df3eab5afab54131e551f03e800de267327de68b61661380626"},
		{name: "RUN without shims", noShims: true, want: "18384c75794f786fd75b52e9259dcf229096b262a9f21b218739b8ac49a91e7c"},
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
			const oldKey = "8205272aa7488e016c17a5f21bce86419e85a3a1720885e9ff18c3430203b5ea"
			plain, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], false, step.goStubID, nil, true)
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
		next, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], step.trailingCopy, step.goStubID, nil, true)
		if err != nil && !errors.Is(err, errWarmMiss) {
			t.Fatalf("%s: %v", step.name, err)
		}
		if next.Key != step.want {
			t.Errorf("%s: snapshot key = %s, want %s", step.name, next.Key, step.want)
		}
		if step.goStubID != "" {
			// Moving this RUN to a different stage changes the recipe path in
			// the ELF, even if the command and its parent snapshot are identical.
			moved, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], step.trailingCopy, shim.RunID(2, i), nil, true)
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

// `ADD file /\$NAME` writes another file with another escape character, although the
// text of the instruction and all variables are the same.
func TestCacheKeysDependOnTheEscapeCharacter(t *testing.T) {
	keys := make(map[string]bool)
	for _, directive := range []string{"", "# escape=`\n"} {
		parsed, err := recipe.Parse(strings.NewReader(directive + "FROM scratch\nENV NAME=value\n"))
		if err != nil {
			t.Fatal(err)
		}
		e := &engine{recipe: parsed}
		s, _, err := e.stepWithSlice(t.Context(), shell.NewLex(parsed.EscapeToken), state{}, parsed.Stages[0].Commands[0], false, "", nil, true)
		if err != nil {
			t.Fatal(err)
		}
		keys[s.Key] = true
	}
	if len(keys) != 2 {
		t.Error("the same instruction has one key with different escape characters")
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

// The Cargo stub depends on what later stages copy, so two recipes that differ
// only there must not share the snapshot of the RUN.
func TestCargoStubCacheKeyDependsOnUses(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader("FROM scratch\nRUN cargo build --release\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{options: Options{Cache: t.TempDir()}, recipe: parsed, warmCheckOnly: true}
	keys := make(map[string]bool)
	for _, uses := range []*shim.CargoUses{nil, {}, {Shipped: true}, {Copies: []string{"/a"}}, {Copies: []string{"/a", "/b"}}} {
		s, _, err := e.stepWithSlice(t.Context(), shell.NewLex(parsed.EscapeToken), state{}, parsed.Stages[0].Commands[0], false, "", uses, true)
		if !errors.Is(err, errWarmMiss) {
			t.Fatal(err)
		}
		keys[s.Key] = true
	}
	if len(keys) != 5 {
		t.Errorf("5 different uses gave %d snapshot keys", len(keys))
	}
}
