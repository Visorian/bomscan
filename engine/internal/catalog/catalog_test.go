package catalog

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

type testLayer struct {
	gz     []byte
	digest v1.Hash
	diffID v1.Hash
	reads  *atomic.Int64
}

func (l *testLayer) Digest() (v1.Hash, error)            { return l.digest, nil }
func (l *testLayer) DiffID() (v1.Hash, error)            { return l.diffID, nil }
func (l *testLayer) Size() (int64, error)                { return int64(len(l.gz)), nil }
func (l *testLayer) MediaType() (types.MediaType, error) { return types.OCILayer, nil }
func (l *testLayer) Compressed() (io.ReadCloser, error) {
	if l.reads != nil {
		l.reads.Add(1)
	}
	return io.NopCloser(bytes.NewReader(l.gz)), nil
}
func (l *testLayer) Uncompressed() (io.ReadCloser, error) {
	if l.reads != nil {
		l.reads.Add(1)
	}
	return gzip.NewReader(bytes.NewReader(l.gz))
}

func makeLayer(t *testing.T, reads *atomic.Int64, files map[string]string) v1.Layer {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for name, content := range files {
		h := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	diffSum := sha256.Sum256(raw.Bytes())
	gzSum := sha256.Sum256(gz.Bytes())
	return &testLayer{
		gz:     gz.Bytes(),
		digest: v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(gzSum[:])},
		diffID: v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(diffSum[:])},
		reads:  reads,
	}
}

func TestCatalogOCILayerShadowingDependenciesAndCaching(t *testing.T) {
	var baseReads, appReads atomic.Int64
	baseLayer := makeLayer(t, &baseReads, map[string]string{
		"etc/os-release": "ID=alpine\nVERSION_ID=3.24.4\n",
		"lib/apk/db/installed": strings.Join([]string{
			"P:musl",
			"V:1.2.6-r3",
			"A:x86_64",
			"p:so:libc.musl-x86_64.so.1=1",
			"",
			"P:old-pkg",
			"V:1.0.0-r0",
			"A:x86_64",
			"",
		}, "\n"),
		"app/node_modules/deleted-dep/package.json": `{"name":"deleted-dep","version":"1.0.0"}`,
		"app/opaque-dir/old-dep/package.json":       `{"name":"old-dep","version":"1.0.0"}`,
	})
	appLayer := makeLayer(t, &appReads, map[string]string{
		// Replaces /lib/apk/db/installed (shadows old-pkg) without touching /etc/os-release.
		"lib/apk/db/installed": strings.Join([]string{
			"P:musl",
			"V:1.2.6-r3",
			"A:x86_64",
			"p:so:libc.musl-x86_64.so.1=1",
			"",
			"P:zlib",
			"V:1.4-r0",
			"A:x86_64",
			"D:so:libc.musl-x86_64.so.1",
			"",
		}, "\n"),
		"app/node_modules/.wh.deleted-dep":      "",
		"app/opaque-dir/.wh..wh..opq":           "",
		"app/opaque-dir/fresh-dep/package.json": `{"name":"@scope/fresh-dep","version":"2.3.4","license":"MIT"}`,
		"usr/share/sbom/bundled.cdx.json":       `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"bundled-only","version":"0.9.0","purl":"pkg:npm/bundled-only@0.9.0","properties":[{"name":"bomscan:provenance","value":"shipped-javascript-artifact"}]}]}`,
	})

	img, err := mutate.AppendLayers(empty.Image, baseLayer, appLayer)
	if err != nil {
		t.Fatal(err)
	}
	cacheRoot := t.TempDir()
	out1 := filepath.Join(t.TempDir(), "sbom1.cdx.json")
	if _, err := CatalogOCIImage(context.Background(), cacheRoot, nil, img, out1, ComposeOptions{
		SourceName: "image@sha256:test",
	}); err != nil {
		t.Fatal(err)
	}
	if baseReads.Load() != 1 || appReads.Load() != 1 {
		t.Fatalf("cold reads = base:%d app:%d, want 1/1", baseReads.Load(), appReads.Load())
	}

	raw, err := os.ReadFile(out1)
	if err != nil {
		t.Fatal(err)
	}
	var bom BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}

	purls := make(map[string]Component)
	var osComp *Component
	for _, c := range bom.Components {
		if c.Type == "operating-system" {
			cp := c
			osComp = &cp
		} else if c.PURL != "" {
			purls[c.PURL] = c
		}
	}
	if osComp == nil || osComp.Name != "alpine" || osComp.Version != "3.24.4" {
		t.Fatalf("unexpected os component: %+v", osComp)
	}
	for _, want := range []string{
		"pkg:apk/alpine/musl@1.2.6-r3?arch=x86_64&distro=alpine-3.24.4",
		"pkg:apk/alpine/zlib@1.4-r0?arch=x86_64&distro=alpine-3.24.4",
		"pkg:npm/%40scope/fresh-dep@2.3.4",
		"pkg:npm/bundled-only@0.9.0",
	} {
		if _, ok := purls[want]; !ok {
			t.Fatalf("missing expected PURL %s; got %v", want, purls)
		}
	}
	for _, forbidden := range []string{
		"pkg:apk/alpine/old-pkg@1.0.0-r0?arch=x86_64&distro=alpine-3.24.4",
		"pkg:npm/deleted-dep@1.0.0",
		"pkg:npm/old-dep@1.0.0",
	} {
		if _, ok := purls[forbidden]; ok {
			t.Fatalf("shadowed/whited-out PURL leaked: %s", forbidden)
		}
	}
	if len(bom.Dependencies) != 1 || !strings.Contains(bom.Dependencies[0].Ref, "zlib@1.4-r0") || len(bom.Dependencies[0].DependsOn) != 1 || !strings.Contains(bom.Dependencies[0].DependsOn[0], "musl@1.2.6-r3") {
		t.Fatalf("unexpected APK dependencies: %+v", bom.Dependencies)
	}

	// Second run on an image sharing baseLayer must read baseLayer 0 times!
	var app2Reads atomic.Int64
	appLayer2 := makeLayer(t, &app2Reads, map[string]string{
		"app/package.json": `{"name":"app2","version":"1.0.0"}`,
	})
	img2, err := mutate.AppendLayers(empty.Image, baseLayer, appLayer2)
	if err != nil {
		t.Fatal(err)
	}
	out2 := filepath.Join(t.TempDir(), "sbom2.cdx.json")
	if _, err := CatalogOCIImage(context.Background(), cacheRoot, nil, img2, out2, ComposeOptions{
		SourceName: "image@sha256:test2",
	}); err != nil {
		t.Fatal(err)
	}
	if baseReads.Load() != 1 {
		t.Fatalf("cached base layer was re-read: %d reads, want 1", baseReads.Load())
	}
	if app2Reads.Load() != 1 {
		t.Fatalf("new app layer reads = %d, want 1", app2Reads.Load())
	}
}

func TestConcurrentCatalogsReadSharedLayerOnce(t *testing.T) {
	var reads atomic.Int64
	layer := makeLayer(t, &reads, map[string]string{
		"app/package.json": `{"name":"shared","version":"1.0.0"}`,
	})
	dir := t.TempDir()
	var scans sync.WaitGroup
	for _, service := range []string{"api", "web", "worker"} {
		img, err := mutate.AppendLayers(empty.Image, layer)
		if err != nil {
			t.Fatal(err)
		}
		scans.Go(func() {
			output := filepath.Join(dir, service+".json")
			if _, err := CatalogOCIImage(t.Context(), dir, nil, img, output, ComposeOptions{SourceName: service}); err != nil {
				t.Error(err)
			}
			if raw, err := os.ReadFile(output); err != nil || !bytes.Contains(raw, []byte("pkg:npm/shared@1.0.0")) {
				t.Errorf("%s missing shared package: %v", service, err)
			}
		})
	}
	scans.Wait()
	if reads.Load() != 1 {
		t.Errorf("shared layer read %d times", reads.Load())
	}
}

func TestDpkgLocationsFollowTheFinalFilesystem(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"var/lib/dpkg/status":                  "Package: demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n",
		"var/lib/dpkg/info/demo.list":          "/bin/demo\n",
		"var/lib/dpkg/info/demo:amd64.md5sums": "",
		"usr/share/doc/shared/copyright":       "License: MIT\n",
	} {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("shared", filepath.Join(root, "usr/share/doc/demo")); err != nil {
		t.Fatal(err)
	}
	base, err := ScanLayerDir(t.Context(), root, false)
	if err != nil {
		t.Fatal(err)
	}
	top := &LayerSummary{Whiteouts: []string{"/var/lib/dpkg/info/demo.list"}}
	data, _, err := Compose([]*LayerSummary{top, base}, ComposeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var bom BOM
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	want := []Occurrence{{Location: "/usr/share/doc/shared/copyright"}, {Location: "/var/lib/dpkg/info/demo:amd64.md5sums"}, {Location: "/var/lib/dpkg/status"}}
	if len(bom.Components) != 1 || bom.Components[0].Evidence == nil || !slices.Equal(bom.Components[0].Evidence.Occurrences, want) {
		t.Fatalf("unexpected dpkg evidence: %s", data)
	}
}

func TestLinkedPackageSurvivesRemovalOfOriginal(t *testing.T) {
	const original = "app/node_modules/@scope/ui/offline/package.json"
	const alias = "app/nested/node_modules/@scope/ui/offline/package.json"
	const pkg = `{"name":"@scope/ui/offline"}`
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: original, Size: int64(len(pkg)), Mode: 0644}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, pkg); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: alias, Typeflag: tar.TypeLink, Linkname: "./" + original}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	base, err := ScanOCILayer(t.Context(), static.NewLayer(buf.Bytes(), types.OCIUncompressedLayer))
	if err != nil {
		t.Fatal(err)
	}
	top := &LayerSummary{Whiteouts: []string{"/" + original}}
	data, _, err := Compose([]*LayerSummary{top, base}, ComposeOptions{FailOnUnsupported: true})
	if err != nil {
		t.Fatal(err)
	}
	var bom BOM
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	if len(bom.Components) != 1 || bom.Components[0].PURL != "pkg:npm/%40scope/ui%2Foffline" {
		t.Fatalf("expected the linked package, got %s", data)
	}
	ev := bom.Components[0].Evidence
	if ev == nil || len(ev.Occurrences) != 1 || ev.Occurrences[0].Location != "/"+alias {
		t.Fatalf("expected only the surviving path, got %s", data)
	}
}

func TestInspectELFGoBinarySelf(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	findings := inspectELF("/test-bin", f, info.Size(), true)
	var stdlib string
	var deps []string
	for _, fd := range findings {
		if fd.Name == "stdlib" && strings.HasPrefix(fd.Version, "go") {
			stdlib = fd.BuildPURL(nil)
		}
		if fd.Name == "github.com/Visorian/bomscan/engine" {
			deps = fd.Deps
		}
	}
	if stdlib == "" || !slices.Contains(deps, stdlib) {
		t.Fatalf("expected the main Go module to depend on %q, got %v", stdlib, deps)
	}
}

func TestDotnetUsesOnlyRuntimeDependenciesOfBundledProjects(t *testing.T) {
	const manifest = `{
		"runtimeTarget":{"name":"linux"},
		"targets":{
			"linux":{
				"app/1":{"dependencies":{"Core":"1"}},
				"Core/1":{"dependencies":{"Lib":"2","app":"1"}}
			},
			"other":{"app/1":{"dependencies":{"Lib":"1"}}}
		},
		"libraries":{
			"app/1":{"type":"project"}, "Core/1":{"type":"project"},
			"Lib/1":{"type":"package"}, "Lib/2":{"type":"package"}
		}
	}`
	layer := makeLayer(t, nil, map[string]string{"app.deps.json": manifest})
	summary, err := ScanOCILayer(t.Context(), layer)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := Compose([]*LayerSummary{summary}, ComposeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var bom BOM
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	if len(bom.Dependencies) != 1 || !strings.HasPrefix(bom.Dependencies[0].Ref, "pkg:nuget/app@1?") ||
		len(bom.Dependencies[0].DependsOn) != 1 || !strings.HasPrefix(bom.Dependencies[0].DependsOn[0], "pkg:nuget/Lib@2?") {
		t.Fatalf("unexpected .NET dependencies: %+v", bom.Dependencies)
	}
}

func TestDotnetUnknownTargetKeepsLibraries(t *testing.T) {
	data := []byte(`{"runtimeTarget":"linux","libraries":{"Lib/2":{"type":"package"}}}`)
	got := parseDotnetDepsJSON("/app.deps.json", data, "dotnet-deps-cataloger")
	if len(got) != 1 || got[0].BuildPURL(nil) != "pkg:nuget/Lib@2" {
		t.Fatalf("lost package information for unrecognized target: %+v", got)
	}
}

func TestDistrolessLibraryProviderMustSurviveWhiteouts(t *testing.T) {
	const lib = "usr/lib/x86_64-linux-gnu/libdemo.so.1"
	base, err := ScanOCILayer(t.Context(), makeLayer(t, nil, map[string]string{
		"var/lib/dpkg/status.d/demo":         "Package: demo\nVersion: 1.0\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/demo.md5sums": strings.Repeat("a", 32) + "  " + lib + "\n",
		lib:                                  "demo",
	}))
	if err != nil {
		t.Fatal(err)
	}
	top := &LayerSummary{Findings: []Finding{{
		FoundBy: "elf-binary-package-cataloger", Ecosystem: "deb", Type: "library",
		Path: "/bin/tool", Name: "tool", Version: "1", Deps: []string{"so:libdemo.so.1"},
	}}}
	for _, removed := range []string{"", "/" + lib, "/var/lib/dpkg/status.d/demo.md5sums"} {
		top.Whiteouts = nil
		if removed != "" {
			top.Whiteouts = []string{removed}
		}
		data, _, err := Compose([]*LayerSummary{top, base}, ComposeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var bom BOM
		if err := json.Unmarshal(data, &bom); err != nil {
			t.Fatal(err)
		}
		if (len(bom.Dependencies) == 1) != (removed == "") {
			t.Fatalf("unexpected dependencies with %q removed: %+v", removed, bom.Dependencies)
		}
	}
}

func TestComposeShadowingReplacedDirAndNonClassifiableFile(t *testing.T) {
	// Lower layer has /app/node_modules/old/package.json and an ELF binary at /usr/local/bin/tool.
	lower := t.TempDir()
	if err := os.MkdirAll(filepath.Join(lower, "app", "node_modules", "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lower, "app", "node_modules", "old", "package.json"), []byte(`{"name":"phantom","version":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(lower, "usr", "local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lower, "usr", "local", "bin", "tool"), exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	// Upper layer replaces /app/node_modules dir with a symlink and replaces
	// /usr/local/bin/tool with a 5-byte non-executable text file.
	upper := t.TempDir()
	if err := os.MkdirAll(filepath.Join(upper, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/somewhere/else", filepath.Join(upper, "app", "node_modules")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(upper, "usr", "local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(upper, "usr", "local", "bin", "tool"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	sumUpper, err := ScanLayerDir(context.Background(), upper, true)
	if err != nil {
		t.Fatal(err)
	}
	sumLower, err := ScanLayerDir(context.Background(), lower, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := Compose([]*LayerSummary{sumUpper, sumLower}, ComposeOptions{SourceName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var bom BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	if len(bom.Components) != 0 {
		t.Fatalf("phantom components survived upper replacement: %+v", bom.Components)
	}
}

func TestLayerCacheInvalidatesOnEngineVersionChange(t *testing.T) {
	root := t.TempDir()
	c1 := LayerCache{Root: root, Version: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	c2 := LayerCache{Root: root, Version: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	c1.Put("base-x", &LayerSummary{Findings: []Finding{{Name: "a"}}})
	if _, ok := c1.Get("base-x"); !ok {
		t.Fatal("expected hit for matching engine version")
	}
	if _, ok := c2.Get("base-x"); ok {
		t.Fatal("cache leaked entry across engine version change")
	}
}

func TestComposeFailClosedOnUnsupportedEcosystems(t *testing.T) {
	rpmLayer := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rpmLayer, "var", "lib", "rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rpmLayer, "var", "lib", "rpm", "rpmdb.sqlite"), []byte("sqlite"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := ScanLayerDir(context.Background(), rpmLayer, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Compose([]*LayerSummary{sum}, ComposeOptions{
		SourceName:        "ubi",
		FailOnUnsupported: true,
	})
	var unsup *UnsupportedEcosystemError
	if !errors.As(err, &unsup) || len(unsup.Reasons) != 1 || unsup.Reasons[0] != "rpm-db" {
		t.Fatalf("expected UnsupportedEcosystemError(rpm-db), got %v", err)
	}
	// If upper layer removes the RPM db via whiteout, Compose succeeds.
	upper := &LayerSummary{Whiteouts: []string{"/var/lib/rpm/rpmdb.sqlite"}}
	if _, _, err := Compose([]*LayerSummary{upper, sum}, ComposeOptions{
		SourceName:        "ubi-cleaned",
		FailOnUnsupported: true,
	}); err != nil {
		t.Fatalf("whited-out RPM db unexpectedly triggered error: %v", err)
	}

	// Expanded markers (redis-server, php, Bitnami .spdx, .dll, /nix/store, .ko) must all fail closed.
	mixedLayer := t.TempDir()
	for _, rel := range []string{
		"usr/local/bin/redis-server",
		"usr/local/bin/php",
		"opt/bitnami/app.spdx",
		"app/service.dll",
		"nix/store/abc-pkg/bin/tool",
		"lib/modules/6.8/kernel/net/foo.ko",
	} {
		full := filepath.Join(mixedLayer, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mixedSum, err := ScanLayerDir(context.Background(), mixedLayer, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Compose([]*LayerSummary{mixedSum}, ComposeOptions{SourceName: "mixed", FailOnUnsupported: true})
	var unsupMixed *UnsupportedEcosystemError
	if !errors.As(err, &unsupMixed) || len(unsupMixed.Reasons) < 6 {
		t.Fatalf("expected >=6 unsupported markers for mixed ecosystems, got %v", err)
	}
}

func TestDerivedGoVersionUsesCommitIdentity(t *testing.T) {
	info := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "493273f0f1d144bb8a0b16f81e02f926244da839"},
		{Key: "vcs.time", Value: "2026-09-13T07:57:50Z"},
		{Key: "vcs.modified", Value: "true"},
	}}
	if got := deriveVCSPseudoVersion(info); got != "v0.0.0-20260913075750-493273f0f1d1" {
		t.Errorf("unexpected Go module version %q", got)
	}
}

func TestNonExecutableGoELFAndLDFlagsVersion(t *testing.T) {
	// Non-executable (0600) Go binary must still be cataloged by 4-byte ELF magic.
	layer := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(layer, "usr", "local", "bin", "nonexec-go-bin")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, exeBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, filepath.Join(layer, "bridge.node")); err != nil {
		t.Fatal(err)
	}
	sum, err := ScanLayerDir(context.Background(), layer, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/usr/local/bin/nonexec-go-bin", "/bridge.node"} {
		if !slices.ContainsFunc(sum.Findings, func(f Finding) bool {
			return f.Path == want && f.Ecosystem == "golang" && f.Name == "stdlib"
		}) {
			t.Errorf("skipped non-executable Go binary %s", want)
		}
	}

	// Verify -ldflags -X version extraction matches Syft's default from-ld-flags.
	info := &debug.BuildInfo{
		Main: debug.Module{Path: "example.com/app", Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "-ldflags", Value: `-s -w -X main.version=1.2.3`},
		},
	}
	if got := deriveVersionFromLDFlags(info); got != "v1.2.3" {
		t.Fatalf("deriveVersionFromLDFlags = %q, want v1.2.3", got)
	}
}

func TestStandalonePythonEggInfo(t *testing.T) {
	const file = "usr/lib/python3/dist-packages/mercurial-6.3.2-py3.11.egg-info"
	layer := makeLayer(t, nil, map[string]string{
		file: "Metadata-Version: 1.1\nName: mercurial\nVersion: 6.3.2\n",
	})
	summary, err := ScanOCILayer(t.Context(), layer)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Findings) != 1 || summary.Findings[0].Path != "/"+file ||
		summary.Findings[0].BuildPURL(nil) != "pkg:pypi/mercurial@6.3.2" {
		t.Fatalf("unexpected Python package metadata: %+v", summary.Findings)
	}
}

func TestPackagedInitScriptDoesNotRequireSyft(t *testing.T) {
	for _, tt := range []struct{ file, contents string }{
		{"lib/apk/db/installed", "P:nginx\nV:1.30.0-r0\nF:etc/init.d\nR:nginx\nF:usr/sbin\nR:nginx\n\n"},
		{"var/lib/dpkg/info/nginx.list", "/etc/init.d/nginx\n/usr/sbin/nginx\n"},
	} {
		t.Run(tt.file, func(t *testing.T) {
			root := t.TempDir()
			for name, contents := range map[string]string{
				tt.file: tt.contents, "etc/init.d/nginx": "#!/bin/sh\n", "usr/sbin/nginx": "binary",
			} {
				file := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(contents), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			layer, err := ScanLayerDir(t.Context(), root, false)
			if err != nil {
				t.Fatal(err)
			}
			opts := ComposeOptions{FailOnUnsupported: true}
			if _, _, err := Compose([]*LayerSummary{layer}, opts); err != nil {
				t.Fatal(err)
			}
			removed := &LayerSummary{Whiteouts: []string{"/" + tt.file}}
			var unsupported *UnsupportedEcosystemError
			if _, _, err := Compose([]*LayerSummary{removed, layer}, opts); !errors.As(err, &unsupported) {
				t.Fatalf("expected unowned nginx to require Syft, got %v", err)
			}
		})
	}
}

func TestNPMManifestLicenses(t *testing.T) {
	for _, tc := range []struct {
		fields string
		want   []string
	}{
		{`"licenses":[{"type":"MIT","url":"LICENSE"}]`, []string{"MIT"}},
		{`"licenses":["ISC",{"type":"MIT"}]`, []string{"ISC", "MIT"}},
		{`"license":"BSD-3-Clause","licenses":["ISC"]`, []string{"BSD-3-Clause"}},
		{`"licenses":{}`, nil},
	} {
		got := parsePackageJSON("/node_modules/ssh2/package.json", []byte(`{"name":"ssh2","version":"1.17.0",`+tc.fields+`}`))
		if len(got) != 1 || !slices.Equal(got[0].Licenses, tc.want) {
			t.Errorf("%s: got %+v, want licenses %v", tc.fields, got, tc.want)
		}
	}
}
