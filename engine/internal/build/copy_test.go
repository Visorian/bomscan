package build

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

func TestVolumeIsExpandedRuntimeMetadata(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader(`FROM scratch
VOLUME ["/data", "$CACHE"]
VOLUME $EMPTY
`))
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{recipe: parsed}
	s := state{Key: "base", Args: map[string]string{"CACHE": "/cache"}}
	lex := shell.NewLex(parsed.EscapeToken)
	s, missed, err := e.step(t.Context(), lex, s, parsed.Stages[0].Commands[0])
	if err != nil || missed || s.Key != "base" {
		t.Fatalf("VOLUME changed the filesystem snapshot: %v, %v, %q", err, missed, s.Key)
	}
	for _, path := range []string{"/data", "/cache"} {
		if _, ok := s.Config.Volumes[path]; !ok {
			t.Errorf("missing volume %q in %v", path, s.Config.Volumes)
		}
	}
	if _, _, err := e.step(t.Context(), lex, s, parsed.Stages[0].Commands[1]); err == nil {
		t.Fatal("accepted a volume that expanded to an empty path")
	}
}

func TestLinkedCopyIgnoresLowerSymlink(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader(`FROM scratch AS build
FROM scratch
COPY --link --from=build /tool /bin/
`))
	if err != nil {
		t.Fatal(err)
	}
	src, lower, cache := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "tool"), []byte("tool"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/other", filepath.Join(lower, "bin")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"locks", "snapshots"} {
		if err := os.Mkdir(filepath.Join(cache, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	e := &engine{
		recipe:  parsed,
		options: Options{Cache: cache},
		states:  []state{{Layers: []string{src}, Key: "build"}},
		roots:   []string{src},
		log:     &syncWriter{w: io.Discard},
	}
	s := state{Layers: []string{lower}, Key: "base"}
	s, _, err = e.step(t.Context(), shell.NewLex(parsed.EscapeToken), s, parsed.Stages[1].Commands[0])
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(filepath.Join(s.Layers[0], "bin")); err != nil || !info.IsDir() {
		t.Fatalf("linked layer did not replace the symlink with a directory: %v, %v", info, err)
	}
	if data, err := os.ReadFile(filepath.Join(s.Layers[0], "bin/tool")); err != nil || string(data) != "tool" {
		t.Fatalf("linked output %q, %v", data, err)
	}
}
