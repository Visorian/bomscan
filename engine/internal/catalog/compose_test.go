package catalog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestVisibleSSH2HelperInAutoCatalog(t *testing.T) {
	const helper = "/app/node_modules/ssh2/util/pagent.exe"
	root := t.TempDir()
	for name, content := range map[string]string{
		"app/node_modules/ssh2/package.json":                `{"name":"ssh2","version":"1.17.0"}`,
		"app/node_modules/a/package.json":                   `{"name":"a","version":"1"}`,
		"app/node_modules/ssh2/node_modules/a/package.json": `{"name":"a","version":"1"}`,
		helper: string(make([]byte, 50688)),
	} {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	base, err := ScanLayerDir(t.Context(), root, false)
	if err != nil {
		t.Fatal(err)
	}
	auto := ComposeOptions{FailOnUnsupported: true, AllowSSH2Helper: true}
	requireFallback := func(layers ...*LayerSummary) {
		t.Helper()
		var unsupported *UnsupportedEcosystemError
		if _, _, err := Compose(layers, auto); !errors.As(err, &unsupported) || !slices.Contains(unsupported.Reasons, "pe-dotnet-binary") {
			t.Fatalf("expected PE fallback, got %v", err)
		}
	}
	// The same path and size alone do not identify the helper.
	requireFallback(base)

	// Cached marker for the published ssh2@1.17.0 file. Avoid shipping a
	// third-party executable in the test fixtures.
	var upper LayerSummary
	const cached = `{
		"shadowPaths":["` + helper + `"],
		"unsupported":[{
			"path":"` + helper + `",
			"reason":"pe-dotnet-binary",
			"sha256":"282aa0848b35408f8aa3caca0d7185d2c79abf1ec07fec8038893d0d4e16b796"
		}]
	}`
	if err := json.Unmarshal([]byte(cached), &upper); err != nil {
		t.Fatal(err)
	}
	// Preserve Syft's richer package metadata when it is available.
	if _, _, err := Compose([]*LayerSummary{&upper, base}, ComposeOptions{FailOnUnsupported: true}); err == nil {
		t.Fatal("verified helper bypassed configured Syft")
	}
	data, _, err := Compose([]*LayerSummary{&upper, base}, auto)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Name, Type, Version, PURL, CPE string
			Properties                     []Property
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 4 || doc.Components[1].Name != "a" || doc.Components[2].Name != "a" {
		t.Fatalf("missing duplicate npm installs: %s", data)
	}
	pe := doc.Components[0]
	if pe.Name != "pagent" || pe.Type != "application" || pe.Version != "UNKNOWN" || pe.PURL != "" || pe.CPE != "cpe:2.3:a:pagent:pagent:*:*:*:*:*:*:*:*" ||
		!slices.Contains(pe.Properties, Property{Name: "syft:package:metadataType", Value: "pe-binary"}) ||
		!slices.Contains(pe.Properties, Property{Name: "syft:location:0:path", Value: helper}) {
		t.Fatalf("unexpected helper identity: %+v", pe)
	}

	// Syft skips manifests with array-valued authors. A newly copied
	// manifest like shell-escape's must keep this image on the Syft path.
	badManifest := &LayerSummary{Findings: parsePackageJSON(
		"/app/node_modules/shell-escape/package.json",
		[]byte(`{"name":"shell-escape","version":"0.2.0","author":["Alice","Bob"]}`),
	)}
	requireFallback(badManifest, &upper, base)
	requireFallback(&LayerSummary{Whiteouts: []string{"/app/node_modules/ssh2/package.json"}}, &upper, base)

	// Hiding the helper restores the native npm deduplication policy.
	hidden := &LayerSummary{Whiteouts: []string{helper}}
	data, _, err = Compose([]*LayerSummary{hidden, &upper, base}, auto)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("hidden helper affected packages: %s", data)
	}
}
