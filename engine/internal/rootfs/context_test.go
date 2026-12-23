package rootfs

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/patternmatcher"
)

func TestLiveContextMatchesFilteredSnapshot(t *testing.T) {
	source, snapshot, expected, actual := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for name, data := range map[string]string{
		"src/package.json": "production", "src/ignored/dead": "excluded", "src/ignored/keep": "included",
		"output/receipt.json": "own output", "cache/blob": "own cache",
	} {
		full := filepath.Join(source, name)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(source, "src/package.json"), filepath.Join(source, "src/hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/app/package.json", filepath.Join(source, "src/symlink")); err != nil {
		t.Fatal(err)
	}
	matcher, err := patternmatcher.New([]string{"src/ignored", "!src/ignored/keep", "output", "cache"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := Copy(ctx, source, snapshot, Sources{Paths: []string{"."}}, "/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}, matcher); err != nil {
		t.Fatal(err)
	}
	if err := Copy(ctx, snapshot, expected, Sources{Paths: []string{"."}}, "/app/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}, nil); err != nil {
		t.Fatal(err)
	}
	inputs, err := OpenContext(source, matcher)
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	plan, err := inputs.Plan(ctx, Sources{Paths: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "src/ignored/dead"), []byte("ignored edit"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := plan.Copy(ctx, actual, "/app/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
	want, err := Digest(ctx, expected)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Digest(ctx, actual)
	if err != nil || got != want {
		t.Fatalf("live COPY differs from snapshot: %s != %s, %v", got, want, err)
	}
}

func TestLiveContextRejectsChangedInputs(t *testing.T) {
	for _, change := range []string{"content", "added", "deleted", "mode", "hardlink", "symlink"} {
		t.Run(change, func(t *testing.T) {
			source := t.TempDir()
			first := filepath.Join(source, "first")
			if err := os.WriteFile(first, []byte("original"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(first, filepath.Join(source, "second")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("first", filepath.Join(source, "alias")); err != nil {
				t.Fatal(err)
			}
			inputs, err := OpenContext(source, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer inputs.Close()
			plan, err := inputs.Plan(t.Context(), Sources{Paths: []string{"*"}})
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "content":
				err = os.WriteFile(first, []byte("modified"), 0644)
			case "added":
				err = os.WriteFile(filepath.Join(source, "third"), []byte("new"), 0644)
			case "deleted":
				err = os.Remove(first)
			case "mode":
				err = os.Chmod(first, 0755)
			case "hardlink":
				if err = os.Remove(filepath.Join(source, "second")); err == nil {
					err = os.WriteFile(filepath.Join(source, "second"), []byte("original"), 0644)
				}
			case "symlink":
				if err = os.Remove(filepath.Join(source, "alias")); err == nil {
					err = os.Symlink("second", filepath.Join(source, "alias"))
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := plan.Copy(t.Context(), t.TempDir(), "/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}); err == nil {
				t.Fatal("COPY accepted inputs different from its key")
			}
			// A previous instruction can be a cache hit without calling Copy.
			if _, err := inputs.Plan(t.Context(), Sources{Paths: []string{"*"}}); err == nil {
				t.Fatal("later COPY accepted a changed build context")
			}
		})
	}
}

func TestLiveContextRejectsModificationDuringCopy(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	file := filepath.Join(source, "package")
	if err := os.WriteFile(file, bytes.Repeat([]byte("a"), 2<<20), 0644); err != nil {
		t.Fatal(err)
	}
	inputs, err := OpenContext(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	plan, err := inputs.Plan(t.Context(), Sources{Paths: []string{"package"}})
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	ctx := &copyReadContext{Context: t.Context(), beforeRead: func() {
		info, err := os.Stat(filepath.Join(dest, "package"))
		if changed || err != nil || info.Size() == 0 {
			return
		}
		in, err := os.OpenFile(file, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := in.WriteAt([]byte("modified"), 1<<20); err != nil {
			t.Fatal(err)
		}
		if err := in.Close(); err != nil {
			t.Fatal(err)
		}
		changed = true
	}}
	err = plan.Copy(ctx, dest, "/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()})
	if !changed || err == nil || !strings.Contains(err.Error(), "context changed") {
		t.Fatalf("mid-copy modification was not rejected: changed=%v, err=%v", changed, err)
	}
}

type copyReadContext struct {
	context.Context
	beforeRead func()
}

func (c *copyReadContext) Err() error {
	c.beforeRead()
	return c.Context.Err()
}

func TestPlanDigestNamesFollowedLinks(t *testing.T) {
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "sub/target"), []byte("contents"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest := func(link string) string {
		if err := os.Symlink("target", filepath.Join(source, "sub", link)); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(filepath.Join(source, "sub", link))
		inputs, err := OpenContext(source, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer inputs.Close()
		plan, err := inputs.Plan(t.Context(), Sources{Paths: []string{"sub/l*"}})
		if err != nil {
			t.Fatal(err)
		}
		return plan.Digest
	}
	// COPY writes the followed link as /out/l0 or /out/l5, so the cached snapshot must differ.
	if digest("l0") == digest("l5") {
		t.Fatal("renaming a followed link kept the COPY digest")
	}
}

func TestLiveContextConcurrentPlanAndCopy(t *testing.T) {
	source := t.TempDir()
	for name, content := range map[string]string{
		"a/file.txt":    "alpha",
		"b/file.txt":    "beta",
		"ignored/x.txt": "skip",
		"ignored/keep":  "keep",
	} {
		full := filepath.Join(source, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	matcher, err := patternmatcher.New([]string{"ignored", "!ignored/keep"})
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := OpenContext(source, matcher)
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()

	const workers = 8
	digests := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			dest := filepath.Join(t.TempDir(), fmt.Sprintf("out-%d", i))
			if err := os.MkdirAll(dest, 0o755); err != nil {
				errs[i] = err
				return
			}
			plan, err := inputs.Plan(t.Context(), Sources{Paths: []string{"."}})
			if err != nil {
				errs[i] = err
				return
			}
			digests[i] = plan.Digest
			errs[i] = plan.Copy(t.Context(), dest, "/app/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()})
		})
	}
	wg.Wait()
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if digests[i] != digests[0] {
			t.Fatalf("worker %d digest %s != %s", i, digests[i], digests[0])
		}
	}
}

func TestPrivateContextReusesSelectionDigestAndDetectsChanges(t *testing.T) {
	source := t.TempDir()
	payload := bytes.Repeat([]byte("bomscan-shared-payload-"), 4096)
	first := filepath.Join(source, "shared.bin")
	if err := os.WriteFile(first, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(first, filepath.Join(source, "hardlink.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("shared.bin", filepath.Join(source, "alias.bin")); err != nil {
		t.Fatal(err)
	}
	// Let kernel timestamps settle past racyStatWindow before the first observation.
	time.Sleep(30 * time.Millisecond)

	// Ordinary mutable context (default) hashes on every Plan call.
	mutable, err := OpenContext(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mutable.Close()
	pMut1, err := mutable.Plan(t.Context(), Sources{Paths: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	mutStats1 := mutable.Stats()
	pMut2, err := mutable.Plan(t.Context(), Sources{Paths: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	mutStats2 := mutable.Stats()
	if mutStats2.SelectionReuses != 0 || mutStats2.BytesHashed != mutStats1.BytesHashed*2 {
		t.Fatalf("mutable context skipped content hashing: stats1=%+v stats2=%+v", mutStats1, mutStats2)
	}

	// Private batch context reuses selection digest and skips re-hashing unchanged bytes.
	private, err := OpenContextWithOptions(source, nil, ContextOptions{ReuseDigests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()
	p1, err := private.Plan(t.Context(), Sources{Paths: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	if p1.Digest != pMut1.Digest || p1.Digest != pMut2.Digest {
		t.Fatalf("private digest %s != mutable digest %s", p1.Digest, pMut1.Digest)
	}
	stats1 := private.Stats()
	if stats1.BytesHashed < int64(len(payload)) || stats1.SelectionReuses != 0 {
		t.Fatalf("unexpected first private stats: %+v", stats1)
	}

	p2, err := private.Plan(t.Context(), Sources{Paths: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	if p2.Digest != p1.Digest {
		t.Fatalf("reused digest %s != first digest %s", p2.Digest, p1.Digest)
	}
	stats2 := private.Stats()
	if stats2.SelectionReuses != 1 || stats2.BytesHashed != stats1.BytesHashed || stats2.FilesHashed != stats1.FilesHashed {
		t.Fatalf("private reuse still re-hashed content: stats1=%+v stats2=%+v", stats1, stats2)
	}

	// Copy using the reused plan still copies verified bytes accurately.
	dest1, dest2 := t.TempDir(), t.TempDir()
	if err := p1.Copy(t.Context(), dest1, "/app/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
	if err := p2.Copy(t.Context(), dest2, "/app/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
	d1, err := Digest(t.Context(), dest1)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Digest(t.Context(), dest2)
	if err != nil || d1 != d2 {
		t.Fatalf("reused CopyPlan output differed: %s vs %s, err=%v", d1, d2, err)
	}

	// Mutating any observed input must never silently reuse its prior digest.
	for _, kind := range []string{"content-settled", "content-racy", "added", "deleted", "mode", "hardlink", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			f := filepath.Join(dir, "first")
			if err := os.WriteFile(f, []byte("original"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(f, filepath.Join(dir, "second")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("first", filepath.Join(dir, "alias")); err != nil {
				t.Fatal(err)
			}
			if kind != "content-racy" {
				time.Sleep(30 * time.Millisecond)
			}
			ctxInputs, err := OpenContextWithOptions(dir, nil, ContextOptions{ReuseDigests: true})
			if err != nil {
				t.Fatal(err)
			}
			defer ctxInputs.Close()
			if _, err := ctxInputs.Plan(t.Context(), Sources{Paths: []string{"*"}}); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "content-settled", "content-racy":
				err = os.WriteFile(f, []byte("modified"), 0o644)
			case "added":
				err = os.WriteFile(filepath.Join(dir, "third"), []byte("new"), 0o644)
			case "deleted":
				err = os.Remove(f)
			case "mode":
				err = os.Chmod(f, 0o755)
			case "hardlink":
				if err = os.Remove(filepath.Join(dir, "second")); err == nil {
					err = os.WriteFile(filepath.Join(dir, "second"), []byte("original"), 0o644)
				}
			case "symlink":
				if err = os.Remove(filepath.Join(dir, "alias")); err == nil {
					err = os.Symlink("second", filepath.Join(dir, "alias"))
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ctxInputs.Plan(t.Context(), Sources{Paths: []string{"*"}}); err == nil {
				t.Fatalf("private reuse silently accepted %s mutation", kind)
			}
		})
	}
}

func TestPrivateCopyRejectsReplacedParent(t *testing.T) {
	source := t.TempDir()
	parent := filepath.Join(source, "src")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	inputs, err := OpenContextWithOptions(source, nil, ContextOptions{ReuseDigests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	plan, err := inputs.Plan(t.Context(), Sources{Paths: []string{"src/package.json"}})
	if err != nil {
		t.Fatal(err)
	}

	// The file itself still matches the plan, but the path now goes through a link.
	if err := os.Rename(parent, filepath.Join(source, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("moved", parent); err != nil {
		t.Fatal(err)
	}
	if err := plan.Copy(t.Context(), t.TempDir(), "/app/", CopyOptions{UID: -1, GID: -1}); err == nil {
		t.Fatal("COPY followed a symlink introduced after planning")
	}
}

func TestLiveContextChecksPartialSelections(t *testing.T) {
	source := t.TempDir()
	for _, name := range []string{"app.js", "app.js.map"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	inputs, err := OpenContext(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	all := Sources{Paths: []string{"."}}
	partial := []Sources{
		{Paths: []string{"."}, Exclude: []string{"*.map"}},
		{Paths: []string{"*.js"}, Parents: true},
	}
	digests := make(map[string]bool)
	for _, sources := range []Sources{partial[0], all, partial[1], all, partial[0]} {
		plan, err := inputs.Plan(t.Context(), sources)
		if err != nil {
			t.Fatalf("%+v: %v", sources, err)
		}
		digests[plan.Digest] = true
	}
	if len(digests) != 3 {
		t.Errorf("3 selections have %d digests", len(digests))
	}
	if err := os.WriteFile(filepath.Join(source, "new.js"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	for _, sources := range partial {
		if _, err := inputs.Plan(t.Context(), sources); err == nil {
			t.Errorf("%+v accepted a file added during the build", sources)
		}
	}
}
