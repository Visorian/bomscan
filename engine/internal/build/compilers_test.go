package build

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestDecisionsOfParallelBuildsAreMerged(t *testing.T) {
	cache := t.TempDir()
	if err := os.Mkdir(filepath.Join(cache, "locks"), 0o755); err != nil {
		t.Fatal(err)
	}
	runs := []string{"1:0", "1:1", "2:0", "3:4"}
	errs := make([]error, len(runs))
	var group sync.WaitGroup
	for i, run := range runs {
		group.Go(func() { errs[i] = writeCompilers(t.Context(), cache, "name", map[string]bool{run: true}) })
	}
	group.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(readCompilers(cache, "name"))); !slices.Equal(got, runs) {
		t.Errorf("stored %v, want %v", got, runs)
	}
}

func TestRemoveSinceKeepsFilesWithOldContent(t *testing.T) {
	directory := t.TempDir()
	name := func(name string) string { return filepath.Join(directory, name) }
	write := func(names ...string) (err error) {
		for _, file := range names {
			err = errors.Join(err, os.MkdirAll(filepath.Dir(name(file)), 0o755), os.WriteFile(name(file), []byte(file), 0o644))
		}
		return err
	}
	if err := write("changed", "mode", "old/linked"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // The clock of a filesystem can have steps of 10 ms.
	start, err := fileClock(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		os.Chmod(name("mode"), 0o600), os.Link(name("old/linked"), name("link")),
		write("changed", "partial", "old/partial", "new/partial", "extracted"),
		os.Chtimes(name("extracted"), time.Unix(0, 0), time.Unix(0, 0)),
		removeSince([]string{directory}, start),
	); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]bool{"mode": true, "old/linked": true, "link": true, "changed": false, "extracted": false, "partial": false, "old/partial": false, "new": false} {
		if _, err := os.Stat(name(file)); (err == nil) != want {
			t.Errorf("%s: kept %t, want %t", file, err == nil, want)
		}
	}
}
