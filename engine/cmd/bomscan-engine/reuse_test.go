package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/kernel"
)

func TestReuseAfterEdit(t *testing.T) {
	w := newRestrictedWorkers(t)
	base := "alpine:3.22"
	if override := os.Getenv("BOMSCAN_E2E_BASE"); override != "" {
		base = override
	}
	// The RUN after the COPY writes other bytes whenever it runs.
	dockerfile := "FROM " + base + ` AS build
COPY source /source
RUN mkdir -p /out/node_modules/app && grep -v '^#' /source > /out/node_modules/app/package.json
FROM ` + base + `
COPY --from=build /out /app
RUN cat /proc/sys/kernel/random/uuid > /ran
`
	context := func(comment, version string) string {
		dir, err := os.MkdirTemp(w.workspace, "context-")
		if err != nil {
			t.Fatal(err)
		}
		source := fmt.Sprintf("# %s\n{\"name\":\"app\",\"version\":%q}\n", comment, version)
		for name, data := range map[string]string{"Dockerfile": dockerfile, "source": source} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	build := func(comment, version string, options ...string) isolatedBuild {
		t.Helper()
		b := w.buildContext(t, nil, context(comment, version), options...)
		b.succeeded(t, kernel.MapHelpers, kernel.NetworkHost)
		if want := "pkg:npm/app@" + version; !slices.Contains(b.purls, want) {
			t.Fatalf("no %s in %v", want, b.purls)
		}
		return b
	}
	same := func(name string, got, want isolatedBuild) {
		t.Helper()
		if got.receipt.FilesystemDigest != want.receipt.FilesystemDigest || !slices.Equal(got.purls, want.purls) {
			t.Fatalf("%s differs: %s %v, want %s %v\n%s", name, got.receipt.FilesystemDigest, got.purls,
				want.receipt.FilesystemDigest, want.purls, got.logs)
		}
	}

	first := build("one", "1.0.0")
	edited := build("two", "1.0.0")
	same("build after an edit", edited, first)
	if !strings.Contains(edited.logs, "cached COPY") {
		t.Errorf("the COPY ran again:\n%s", edited.logs)
	}
	if _, present := edited.receipt.Build.PhaseSeconds["fingerprint"]; !present {
		t.Error("the first build after an edit used the digest of other source stages")
	}
	repeated := build("two", "1.0.0")
	same("unchanged build", repeated, first)
	for _, phase := range []string{"provenance", "bundle", "fingerprint"} {
		if _, present := repeated.receipt.Build.PhaseSeconds[phase]; present || !repeated.receipt.SBOM.Cached {
			t.Errorf("an unchanged build after an edit ran %s:\n%s", phase, repeated.logs)
		}
	}
	same("verified build", build("two", "1.0.0", "--verify"), first)
	if changed := build("two", "2.0.0"); changed.receipt.FilesystemDigest == first.receipt.FilesystemDigest {
		t.Error("a changed file gave the same digest")
	}

	// Targets of one batch compare with the same previous copy at the same time.
	manifest := batchManifest{SchemaVersion: batchManifestSchema}
	versions := []string{"1.0.0", "2.0.0", "2.0.0", "3.0.0", "1.0.0"}
	for i, version := range versions {
		dir := context(fmt.Sprint("target ", i), version)
		manifest.Targets = append(manifest.Targets, batchTarget{ID: fmt.Sprint(i), Context: dir, Output: filepath.Join(dir, "out")})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(w.workspace, "batch.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, logs, err := w.run(t, nil, "build-batch", "--syft=", "--cache", w.cache, "--manifest", path); err != nil {
		t.Fatalf("batch: %v\n%s", err, logs)
	}
	for i, target := range manifest.Targets {
		data, err := os.ReadFile(filepath.Join(target.Output, "sbom.cdx.json"))
		if want := "pkg:npm/app@" + versions[i] + `"`; err != nil || !strings.Contains(string(data), want) {
			t.Errorf("target %d has no %s: %v", i, want, err)
		}
	}
}
