package build

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/kernel"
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
		recipe:   parsed,
		options:  Options{Cache: cache},
		states:   []state{{Layers: []string{src}, Key: "build"}},
		roots:    []string{src},
		rootKeys: make([][]string, 1),
		log:      &syncWriter{w: io.Discard},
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

func TestCopiedLayersAreFullAndHaveTheirOwnKeys(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader(`FROM scratch AS build
FROM scratch
COPY --link --from=build /tool /bin/
`))
	if err != nil {
		t.Fatal(err)
	}
	src, lower, cache := t.TempDir(), t.TempDir(), t.TempDir()
	err = errors.Join(
		os.WriteFile(filepath.Join(src, "tool"), []byte("tool"), 0755),
		os.WriteFile(filepath.Join(lower, "kept"), []byte("kept"), 0644),
		os.Mkdir(filepath.Join(lower, "other"), 0755),
		os.Symlink("other", filepath.Join(lower, "bin")),
		os.Mkdir(filepath.Join(cache, "locks"), 0755),
		os.Mkdir(filepath.Join(cache, "snapshots"), 0755),
	)
	if err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]kernel.Layers)
	for _, layers := range []kernel.Layers{kernel.LayersOverlay, kernel.LayersCopy} {
		e := &engine{
			recipe:   parsed,
			options:  Options{Cache: cache, Layers: layers},
			states:   []state{{Layers: []string{src}, Key: "build"}},
			roots:    []string{src},
			rootKeys: make([][]string, 1),
			log:      &syncWriter{w: io.Discard},
		}
		s, _, err := e.step(t.Context(), shell.NewLex(parsed.EscapeToken), state{Layers: []string{lower}, Key: "base"}, parsed.Stages[1].Commands[0])
		if err != nil {
			t.Fatal(err)
		}
		keys[s.Key] = layers
		if layers == kernel.LayersOverlay {
			continue
		}
		if len(s.Layers) != 1 {
			t.Fatalf("layers: %v", s.Layers)
		}
		for name, want := range map[string]string{"kept": "kept", "bin/tool": "tool"} {
			if data, err := os.ReadFile(filepath.Join(s.Layers[0], name)); err != nil || string(data) != want {
				t.Errorf("%s: %q, %v", name, data, err)
			}
		}
		if entries, err := os.ReadDir(filepath.Join(s.Layers[0], "other")); err != nil || len(entries) != 0 {
			t.Errorf("COPY --link followed the symlink below it: %v, %v", entries, err)
		}
	}
	if len(keys) != 2 {
		t.Fatalf("overlay and copy share a snapshot: %v", keys)
	}
}

func TestShellFormRunsThroughTheCurrentShell(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader(`FROM scratch
ENTRYPOINT exec serve
SHELL ["/bin/bash", "-c"]
CMD exec "$APP" --port 80
CMD ["serve", "$APP"]
`))
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{recipe: parsed}
	s := state{Key: "base", Args: map[string]string{}}
	lex := shell.NewLex(parsed.EscapeToken)
	want := [][]string{nil, nil, {"/bin/bash", "-c", `exec "$APP" --port 80`}, {"serve", "$APP"}}
	for i, command := range parsed.Stages[0].Commands {
		if s, _, err = e.step(t.Context(), lex, s, command); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(s.Config.Cmd, want[i]) {
			t.Errorf("after %s: Cmd = %q, want %q", command, s.Config.Cmd, want[i])
		}
	}
	if want := []string{"/bin/sh", "-c", "exec serve"}; !slices.Equal(s.Config.Entrypoint, want) {
		t.Errorf("Entrypoint = %q, want %q", s.Config.Entrypoint, want)
	}
}
