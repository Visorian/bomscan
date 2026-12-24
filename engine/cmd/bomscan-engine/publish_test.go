package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// publishRestricted publishes in a process whose renameat2 lacks RENAME_NOREPLACE.
func publishRestricted(from, to string) (string, error) {
	output, err := exec.Command(os.Args[0], "__restrict", "rename", os.Args[0], "__publish", from, to).CombinedOutput()
	return string(output), err
}

func stage(t *testing.T, directory, content string) string {
	t.Helper()
	staging, err := os.MkdirTemp(directory, ".bomscan-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "receipt.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return staging
}

func TestPublishWithoutRenameNoReplace(t *testing.T) {
	for name, tc := range map[string]struct {
		occupy func(output string) error
		want   string
	}{
		"new output":      {func(string) error { return nil }, ""},
		"empty directory": {func(output string) error { return os.Mkdir(output, 0o755) }, "file exists"},
		"directory": {func(output string) error {
			return os.CopyFS(output, os.DirFS("../../examples/restricted"))
		}, "file exists"},
		"file":          {func(output string) error { return os.WriteFile(output, []byte("kept"), 0o644) }, "file exists"},
		"dangling link": {func(output string) error { return os.Symlink("missing", output) }, "file exists"},
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			output := filepath.Join(directory, "out")
			if err := tc.occupy(output); err != nil {
				t.Fatal(err)
			}
			before, _ := os.Lstat(output)
			staging := stage(t, directory, "new")
			logs, err := publishRestricted(staging, output)
			if tc.want == "" {
				data, readErr := os.ReadFile(filepath.Join(output, "receipt.json"))
				if err != nil || readErr != nil || string(data) != "new" {
					t.Fatalf("publish: %v, receipt %q, %v\n%s", err, data, readErr, logs)
				}
				if _, err := os.Lstat(staging); !os.IsNotExist(err) {
					t.Fatalf("staging remains: %v", err)
				}
				return
			}
			after, statErr := os.Lstat(output)
			if err == nil || !strings.Contains(logs, tc.want) || statErr != nil || !os.SameFile(before, after) {
				t.Fatalf("publish: %v, %v, want %q and the old output in:\n%s", err, statErr, tc.want, logs)
			}
			if _, err := os.Stat(filepath.Join(staging, "receipt.json")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPublishRaceWithoutRenameNoReplace(t *testing.T) {
	directory := t.TempDir()
	output := filepath.Join(directory, "out")
	results := make(chan string)
	const publishers = 8
	for i := range publishers {
		content := strconv.Itoa(i)
		staging := stage(t, directory, content)
		go func() {
			if _, err := publishRestricted(staging, output); err != nil {
				content = ""
			}
			results <- content
		}()
	}
	var winners []string
	for range publishers {
		if content := <-results; content != "" {
			winners = append(winners, content)
		}
	}
	data, err := os.ReadFile(filepath.Join(output, "receipt.json"))
	if err != nil || len(winners) != 1 || string(data) != winners[0] {
		t.Fatalf("winners %v, receipt %q, %v", winners, data, err)
	}
}
