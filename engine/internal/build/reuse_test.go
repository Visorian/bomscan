package build

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/moby/buildkit/frontend/dockerfile/shell"
	"golang.org/x/sys/unix"

	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
)

func TestCopyReuse(t *testing.T) {
	if os.Getenv("BOMSCAN_E2E_SYFT") == "" {
		t.Skip("enable native executor checks with BOMSCAN_E2E_SYFT")
	}
	for _, layers := range []kernel.Layers{kernel.LayersOverlay, kernel.LayersCopy} {
		t.Run(string(layers), func(t *testing.T) {
			t.Parallel()
			var logs strings.Builder
			// Only the worker can mount, and only it can change and remove files of other owners.
			if err := kernel.Enter(t.Context(), kernel.MapHelpers, []string{t.TempDir(), string(layers)}, nil, io.Discard, &logs); err != nil {
				t.Fatalf("%v\n%s", err, &logs)
			}
		})
	}
}

// copyCase copies from a stage whose files change between two builds.
type copyCase struct {
	name, copy string
	change     func(at func(string) string) error
	reused     bool
}

var copyCases = []copyCase{
	{"same files", "/out /in", func(func(string) string) error { return nil }, true},
	{"timestamp", "/out /in", func(at func(string) string) error {
		return unix.Utimes(at("out/a.txt"), []unix.Timeval{{Sec: 1}, {Sec: 1}})
	}, true},
	{"content", "/out /in", func(at func(string) string) error { return os.WriteFile(at("out/b.txt"), []byte("B"), 0o644) }, false},
	{"mode", "/out /in", func(at func(string) string) error { return os.Chmod(at("out/b.txt"), 0o755) }, false},
	{"directory mode", "/out /in", func(at func(string) string) error { return os.Chmod(at("out/dir"), 0o700) }, false},
	{"owner", "/out /in", func(at func(string) string) error { return os.Lchown(at("out/b.txt"), 1, 0) }, false},
	{"group of a link", "/out /in", func(at func(string) string) error { return os.Lchown(at("out/link"), 0, 1) }, false},
	{"link target", "/out /in", func(at func(string) string) error {
		return errors.Join(os.Remove(at("out/link")), os.Symlink("b.txt", at("out/link")))
	}, false},
	{"extended attribute", "/out /in", func(at func(string) string) error {
		return unix.Setxattr(at("out/b.txt"), "user.note", []byte("value"), 0)
	}, false},
	{"added wildcard match", "/out/*.txt /in/", func(at func(string) string) error { return os.WriteFile(at("out/c.txt"), nil, 0o644) }, false},
	{"removed wildcard match", "/out/*.txt /in/", func(at func(string) string) error { return os.Remove(at("out/b.txt")) }, false},
	{"no wildcard match", "/out/*.txt /in/", func(at func(string) string) error { return os.WriteFile(at("out/other"), nil, 0o644) }, true},
	{"excluded file", "--exclude=dir /out /in", func(at func(string) string) error { return os.WriteFile(at("out/dir/file"), []byte("x"), 0o644) }, true},
	{"file beside an exclusion", "--exclude=dir /out /in", func(at func(string) string) error { return os.WriteFile(at("out/b.txt"), []byte("x"), 0o644) }, false},
	{"broken hard link", "/out /in", func(at func(string) string) error {
		return errors.Join(os.Remove(at("out/hard")), os.WriteFile(at("out/hard"), []byte("a"), 0o644))
	}, false},
	{"other hard link", "/out /in", func(at func(string) string) error {
		return errors.Join(os.Remove(at("out/hard")), os.WriteFile(at("out/hard"), []byte("a"), 0o644),
			os.Remove(at("out/dir/file")), os.Link(at("out/a.txt"), at("out/dir/file")))
	}, false},
	{"hard link outside the selection", "/out /in", func(at func(string) string) error { return os.Link(at("out/b.txt"), at("elsewhere")) }, true},
	{"socket", "/out /in", addSocket, true},
	{"socket beside an exclusion", "--exclude=dir /out /in", addSocket, true},
	{"socket that matches a wildcard", "/out/*.txt /in/", addSocket, true},
	{"file outside the selection", "/out /in", func(at func(string) string) error { return os.WriteFile(at("elsewhere"), nil, 0o644) }, true},
}

func addSocket(at func(string) string) error {
	return unix.Mknod(at("out/socket.txt"), unix.S_IFSOCK|0o600, 0)
}

func runCopyReuse(workspace string, layers kernel.Layers) (err error) {
	defer func() {
		entries, readErr := os.ReadDir(workspace)
		err = errors.Join(err, readErr)
		for _, entry := range entries {
			err = errors.Join(err, os.RemoveAll(filepath.Join(workspace, entry.Name())))
		}
	}()
	var failures []error
	for i, tc := range copyCases {
		c, err := newCopyCache(filepath.Join(workspace, fmt.Sprint(i)), layers, tc.copy)
		if err == nil {
			err = c.check(tc)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", tc.name, err))
		}
	}
	for name, check := range map[string]func(*copyCache) error{
		"replaced source": (*copyCache).checkReplacedSource, "replaced mount": (*copyCache).checkReplacedMount,
		"replaced result": (*copyCache).checkReplacedResult, "result replaced while comparing": (*copyCache).checkResultReplacedWhileComparing,
		"parallel": (*copyCache).checkParallel,
	} {
		// With an exclusion, the COPY reads the mounted stage.
		c, err := newCopyCache(filepath.Join(workspace, name), layers, "--exclude=dir /out /in")
		if err == nil {
			err = check(c)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(failures...)
}

type copyCache struct {
	dir    string
	layers kernel.Layers
	copy   string
	batch  *BatchCache
	// mounted is called once a build has mounted the source stage.
	mounted func() error
	// comparing is called once a build compares the files of two stages.
	comparing func() error
}

// comparingContext calls the hook at the first check for cancellation after a stage is mounted.
type comparingContext struct {
	context.Context
	engine *engine
	hook   func() error
}

func (c *comparingContext) Err() error {
	if c.hook == nil || len(c.engine.mountedRoots) == 0 {
		return nil
	}
	hook := c.hook
	c.hook = nil
	return hook()
}

func newCopyCache(dir string, layers kernel.Layers, copy string) (*copyCache, error) {
	c := &copyCache{dir: dir, layers: layers, copy: copy}
	for _, name := range []string{"locks", "snapshots", "work"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			return nil, err
		}
	}
	_, err := c.stage("parent", func(func(string) string) error { return nil })
	return c, err
}

// stage commits a snapshot, as a RUN that nobody can predict would.
func (c *copyCache) stage(key string, change func(at func(string) string) error) (state, error) {
	upper := filepath.Join(c.dir, "snapshots", key, "upper")
	at := func(name string) string { return filepath.Join(upper, name) }
	s := state{Layers: []string{upper}, Key: key}
	var err error
	if s.CommitID, err = newCommitID(); err != nil {
		return s, err
	}
	data, err := json.Marshal(s)
	return s, errors.Join(err, os.RemoveAll(filepath.Dir(upper)),
		os.MkdirAll(at("out/dir"), 0o755),
		os.WriteFile(at("out/a.txt"), []byte("a"), 0o644),
		os.WriteFile(at("out/b.txt"), []byte("b"), 0o644),
		os.WriteFile(at("out/dir/file"), []byte("a"), 0o644),
		os.Symlink("a.txt", at("out/link")),
		os.Link(at("out/a.txt"), at("out/hard")),
		change(at),
		os.WriteFile(filepath.Join(filepath.Dir(upper), "state.json"), data, 0o644))
}

func (c *copyCache) engine(source state, warm bool) (*engine, error) {
	parsed, err := recipe.Parse(strings.NewReader("FROM scratch AS build\nFROM scratch\nCOPY --from=build " + c.copy + "\n"))
	if err != nil {
		return nil, err
	}
	e := &engine{
		recipe: parsed, options: Options{Cache: c.dir, Layers: c.layers, Batch: c.batch},
		states: []state{source, {}}, roots: make([]string, 2), rootKeys: make([][]string, 2), warmCheckOnly: warm, log: &syncWriter{w: io.Discard},
	}
	if !warm {
		e.workspace, err = os.MkdirTemp(filepath.Join(c.dir, "work"), "build-")
	}
	return e, err
}

// run executes the COPY of a new build. It returns a digest of the files it wrote.
func (c *copyCache) run(source state) (result state, missed bool, digest string, err error) {
	e, err := c.engine(source, false)
	if err != nil {
		return result, false, "", err
	}
	defer func() {
		for _, root := range e.mountedRoots {
			err = errors.Join(err, unmount(root))
		}
	}()
	if c.mounted != nil {
		if _, err := e.stageRoot(0); err != nil {
			return result, false, "", err
		}
		if err := c.mounted(); err != nil {
			return result, false, "", err
		}
	}
	parent, err := e.readSnapshot("parent")
	if err != nil {
		return result, false, "", err
	}
	ctx, lex := context.Background(), shell.NewLex(e.recipe.EscapeToken)
	if c.comparing != nil {
		ctx = &comparingContext{ctx, e, c.comparing}
	}
	if result, missed, err = e.step(ctx, lex, parent, e.recipe.Stages[1].Commands[0]); err != nil {
		return result, missed, "", err
	}
	root, err := e.mount(ctx, result, "")
	if err != nil {
		return result, missed, "", err
	}
	hash, err := rootfs.Digest(ctx, root)
	return result, missed, hash.String(), errors.Join(err, unmount(root))
}

// precheck looks the COPY up as the host does, which cannot mount.
func (c *copyCache) precheck(source state) (state, error) {
	e, err := c.engine(source, true)
	if err != nil {
		return state{}, err
	}
	parent, err := e.readSnapshot("parent")
	if err != nil {
		return state{}, err
	}
	result, _, err := e.step(context.Background(), shell.NewLex(e.recipe.EscapeToken), parent, e.recipe.Stages[1].Commands[0])
	return result, err
}

func (c *copyCache) check(tc copyCase) error {
	before, err := c.stage("before", func(func(string) string) error { return nil })
	if err != nil {
		return err
	}
	after, err := c.stage("after", tc.change)
	if err != nil {
		return err
	}
	first, missed, _, err := c.run(before)
	if err != nil || !missed {
		return errors.Join(err, fmt.Errorf("first copy ran: %t", missed))
	}
	second, missed, digest, err := c.run(after)
	if err != nil || missed == tc.reused {
		return errors.Join(err, fmt.Errorf("second copy ran: %t", missed))
	}
	if same := first.Key == second.Key && first.CommitID == second.CommitID && first.Layers[0] == second.Layers[0]; same != tc.reused {
		return fmt.Errorf("later steps see the same snapshot: %t", same)
	}
	if found, err := c.precheck(after); err != nil || found.CommitID != second.CommitID {
		return errors.Join(err, fmt.Errorf("precheck found %q, want %q", found.CommitID, second.CommitID))
	}
	if err := os.RemoveAll(filepath.Join(c.dir, "copies")); err != nil {
		return err
	}
	if after, err = c.stage("again", tc.change); err != nil {
		return err
	}
	if _, missed, want, err := c.run(after); err != nil || !missed || digest != want {
		return errors.Join(err, fmt.Errorf("a copy without a record ran: %t, digest %s instead of %s", missed, digest, want))
	}
	return nil
}

func (c *copyCache) checkReplacedSource() error {
	none := func(func(string) string) error { return nil }
	before, err := c.stage("before", none)
	if err != nil {
		return err
	}
	if _, _, _, err := c.run(before); err != nil {
		return err
	}
	changed := func(at func(string) string) error { return os.WriteFile(at("out/b.txt"), []byte("B"), 0o644) }
	after, err := c.stage("after", changed)
	if err != nil {
		return err
	}
	// The old key now holds the new files, but the recorded copy has the old ones.
	if _, err := c.stage("before", changed); err != nil {
		return err
	}
	result, missed, _, err := c.run(after)
	if err != nil || !missed {
		return errors.Join(err, fmt.Errorf("copy ran: %t", missed))
	}
	if data, err := os.ReadFile(filepath.Join(result.Layers[0], "in/b.txt")); err != nil || string(data) != "B" {
		return errors.Join(err, fmt.Errorf("copied %q", data))
	}
	return nil
}

func (c *copyCache) checkReplacedMount() error {
	none := func(func(string) string) error { return nil }
	changed := func(at func(string) string) error { return os.WriteFile(at("out/b.txt"), []byte("B"), 0o644) }
	replace := func(key string, change func(func(string) string) error) func() error {
		return func() error {
			// The mount keeps the old files.
			directory := filepath.Join(c.dir, "snapshots", key)
			if err := os.Rename(directory, directory+"-old"); err != nil {
				return err
			}
			_, err := c.stage(key, change)
			return err
		}
	}
	before, err := c.stage("before", none)
	if err != nil {
		return err
	}
	c.mounted = replace("before", changed)
	if _, _, _, err := c.run(before); err != nil {
		return err
	}
	c.mounted = nil
	after, err := c.stage("after", changed)
	if err != nil {
		return err
	}
	result, missed, _, err := c.run(after)
	if err != nil {
		return err
	}
	if data, err := os.ReadFile(filepath.Join(result.Layers[0], "in/b.txt")); err != nil || string(data) != "B" || !missed {
		return errors.Join(err, fmt.Errorf("copy of the new files has %q and ran: %t", data, missed))
	}
	next, err := c.stage("next", changed)
	if err != nil {
		return err
	}
	c.mounted = replace("next", none)
	if _, missed, _, err := c.run(next); err != nil || !missed {
		return errors.Join(err, fmt.Errorf("copy from a stage replaced after the mount ran: %t", missed))
	}
	return nil
}

func (c *copyCache) checkReplacedResult() error {
	none := func(func(string) string) error { return nil }
	before, err := c.stage("before", none)
	if err != nil {
		return err
	}
	first, _, _, err := c.run(before)
	if err != nil {
		return err
	}
	for i, replace := range []func() error{
		func() error { return os.RemoveAll(filepath.Dir(first.Layers[0])) },
		func() error { _, err := c.stage(first.Key, none); return err },
	} {
		after, err := c.stage(fmt.Sprint("after", i), none)
		if err != nil {
			return err
		}
		if _, missed, _, err := c.run(after); err != nil || missed {
			return errors.Join(err, fmt.Errorf("copy %d ran: %t", i, missed))
		}
		if err := replace(); err != nil {
			return err
		}
		if _, err := c.precheck(after); !errors.Is(err, errWarmMiss) {
			return fmt.Errorf("precheck %d accepted a stale reference: %v", i, err)
		}
		if first, missed, _, err := c.run(after); err != nil || !missed || first.CommitID == "" {
			return errors.Join(err, fmt.Errorf("copy %d with a stale reference ran: %t", i, missed))
		}
		if _, err := c.precheck(after); err != nil {
			return fmt.Errorf("precheck %d after the copy: %w", i, err)
		}
		// Record the result under its own key again for the next replacement.
		if err := os.RemoveAll(filepath.Dir(first.Layers[0])); err != nil {
			return err
		}
		if first, _, _, err = c.run(before); err != nil {
			return err
		}
	}
	return nil
}

func (c *copyCache) checkResultReplacedWhileComparing() error {
	none := func(func(string) string) error { return nil }
	before, err := c.stage("before", none)
	if err != nil {
		return err
	}
	first, _, _, err := c.run(before)
	if err != nil {
		return err
	}
	after, err := c.stage("after", none)
	if err != nil {
		return err
	}
	replaced := false
	c.comparing = func() error {
		replaced = true
		_, err := c.stage(first.Key, func(at func(string) string) error {
			return errors.Join(os.Mkdir(at("in"), 0o755), os.WriteFile(at("in/b.txt"), []byte("other"), 0o644))
		})
		return err
	}
	result, missed, _, err := c.run(after)
	if err != nil || !replaced || !missed {
		return errors.Join(err, fmt.Errorf("replaced the result: %t, copy ran: %t", replaced, missed))
	}
	if data, err := os.ReadFile(filepath.Join(result.Layers[0], "in/b.txt")); err != nil || string(data) != "b" {
		return errors.Join(err, fmt.Errorf("copied %q", data))
	}
	return nil
}

func (c *copyCache) checkParallel() error {
	c.batch = NewBatchCache(nil)
	before, err := c.stage("before", func(func(string) string) error { return nil })
	if err != nil {
		return err
	}
	first, _, _, err := c.run(before)
	if err != nil {
		return err
	}
	var group sync.WaitGroup
	failures := make([]error, 24)
	for i := range failures {
		// Every third target shares its stage, and every other stage has other files.
		content := []string{"b", "B"}[i/3%2]
		if i%3 == 0 {
			if _, err := c.stage(fmt.Sprint("stage", i/3), func(at func(string) string) error {
				return errors.Join(os.WriteFile(at("out/b.txt"), []byte(content), 0o644), os.WriteFile(at("elsewhere"), []byte{byte(i)}, 0o644))
			}); err != nil {
				return err
			}
		}
		source, err := (&engine{options: Options{Cache: c.dir}}).readSnapshot(fmt.Sprint("stage", i/3))
		if err != nil {
			return err
		}
		cache := *c
		if i%3 == 2 {
			cache.batch = nil // Another process only shares the files.
		}
		group.Go(func() {
			result, _, _, err := cache.run(source)
			if err == nil {
				var data []byte
				data, err = os.ReadFile(filepath.Join(result.Layers[0], "in/b.txt"))
				if string(data) != content {
					err = errors.Join(err, fmt.Errorf("copied %q, want %q", data, content))
				}
			}
			failures[i] = err
		})
	}
	group.Wait()
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if again, missed, _, err := c.run(before); err != nil || missed || again.CommitID != first.CommitID {
		return errors.Join(err, errors.New("the first copy is no longer cached"))
	}
	return nil
}
