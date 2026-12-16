package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fetch and sbom must not run with an empty engine hash: it turns off the
// layer cache's engine version check. An execute-only binary can run but
// cannot read /proc/self/exe, so hashing itself fails.
func TestFetchAndSBOMFailWhenTheEngineCannotHashItself(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads an execute-only binary, so hashing cannot fail")
	}
	workspace := t.TempDir()
	binary := filepath.Join(workspace, "bomscan-engine")
	compile := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	compile.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile real CLI: %v\n%s", err, output)
	}
	if err := os.Chmod(binary, 0o111); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(workspace, "cache")
	for name, args := range map[string][]string{
		"fetch": {"fetch", "--image", "registry.invalid/app:1", "--cache", cache, "--output", filepath.Join(workspace, "fetch")},
		"sbom":  {"sbom", "--image", "app=registry.invalid/app:1", "--cache", cache, "--output", filepath.Join(workspace, "sbom")},
	} {
		t.Run(name, func(t *testing.T) {
			command := exec.CommandContext(t.Context(), binary, args...)
			var stderr bytes.Buffer
			command.Stderr = &stderr
			err := command.Run()
			if err == nil {
				t.Fatal("succeeded without hashing the engine binary")
			}
			if want := "hash engine binary: open /proc/self/exe: permission denied"; !strings.Contains(stderr.String(), want) {
				t.Fatalf("stderr does not contain %q:\n%s", want, stderr.String())
			}
		})
	}
}
