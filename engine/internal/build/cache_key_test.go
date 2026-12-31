package build

import (
	"errors"
	"io"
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
		noShims      bool
		want         string
	}{
		{name: "ARG", want: "cd774105f03ced91bed54c531507d82726e72f1bdfee79dec5d5fc0e485f52ae"},
		{name: "ENV", want: "06b7548dff5ee994b25a3f09ab223edd84b00d2d299199fe4f87bf10c166243d"},
		{name: "COPY --chown without group", want: "adf3df5c9617c7dba5c4f8bd12d175915a6dfa785874ef3e0a1c91cf7aff43f6"},
		{name: "USER without group", want: "848d8b02f62c203508de4968423d28777cd5ca6e2a157fd2e48c770f07f5def1"},
		{name: "COPY --chown with primary group", want: "4b0def25f07cebce0e6f0a16c20cbee70d1a69848794d19345852df3446fe26d"},
		{name: "trailing COPY --chown", trailingCopy: true, want: "aa98bfaebc221aa7350b5c8b94ad6fedf235905438e94a90a9b85e8aa17e38a2"},
		{name: "RUN with shims", want: "82df5ec517762fc6545e1f54dd38d51cfcb60ba4b645c5334a344ae35ca7f2bf"},
		{name: "RUN after a RUN with shims", want: "3bf9da812054c843d70149c3bbe5c3606a103ac6ae63a00e1abfffcef66f7559"},
		{name: "RUN without shims", noShims: true, want: "e6f5d9bf210d0983779946a7659fd6d17832eb2be980ceee5f6000e1886726bb"},
	}
	if len(steps) != len(commands) {
		t.Fatalf("%d steps for %d commands", len(steps), len(commands))
	}
	for i, step := range steps {
		e.options.NoShims = step.noShims
		next, _, err := e.stepWithSlice(t.Context(), lex, s, commands[i], step.trailingCopy, "", nil, true)
		if err != nil && !errors.Is(err, errWarmMiss) {
			t.Fatalf("%s: %v", step.name, err)
		}
		if next.Key != step.want {
			t.Errorf("%s: snapshot key = %s, want %s", step.name, next.Key, step.want)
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

// The Cargo stub depends on what later stages copy, so two recipes that differ
// only there must not share the snapshot of the RUN.
func TestCargoStubCacheKeyDependsOnUses(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader("FROM scratch\nRUN cargo build --release\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{options: Options{Cache: t.TempDir()}, recipe: parsed, warmCheckOnly: true}
	keys := make(map[string]bool)
	for _, uses := range []*shim.CargoUses{nil, {}, {Shipped: true}, {Copies: []string{"/a"}}, {Copies: []string{"/a", "/b"}}, {Later: true}, {Later: true, Named: []string{"target"}}} {
		s, _, err := e.stepWithSlice(t.Context(), shell.NewLex(parsed.EscapeToken), state{}, parsed.Stages[0].Commands[0], false, "", uses, true)
		if !errors.Is(err, errWarmMiss) {
			t.Fatal(err)
		}
		keys[s.Key] = true
	}
	if len(keys) != 7 {
		t.Errorf("7 different uses gave %d snapshot keys", len(keys))
	}
}

// A RUN that needs a compiler does the same as with --no-shims, so both share a snapshot
// that no RUN with shims can use.
func TestCompilingRunHasItsOwnCacheKey(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader("FROM scratch\nRUN make\n"))
	if err != nil {
		t.Fatal(err)
	}
	key := func(noShims bool, compile map[string]bool, runID string) string {
		e := &engine{options: Options{Cache: t.TempDir(), NoShims: noShims}, recipe: parsed, warmCheckOnly: true, compile: compile}
		s, _, err := e.stepWithSlice(t.Context(), shell.NewLex(parsed.EscapeToken), state{}, parsed.Stages[0].Commands[0], false, runID, nil, true)
		if !errors.Is(err, errWarmMiss) {
			t.Fatal(err)
		}
		return s.Key
	}
	compile := map[string]bool{"0:0": true}
	if shims, compiled := key(false, nil, "0:0"), key(false, compile, "0:0"); shims == compiled || compiled != key(true, nil, "0:0") {
		t.Error("the key does not tell whether a RUN compiles")
	}
	if key(false, compile, "0:1") != key(false, nil, "2:0") {
		t.Error("the position of a RUN with shims is in its key")
	}
}
