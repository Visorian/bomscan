package catalog

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestImageBundleVisibility(t *testing.T) {
	layer := func(files map[string]string) *LayerSummary {
		t.Helper()
		summary, err := ScanOCILayer(t.Context(), makeLayer(t, nil, files))
		if err != nil {
			t.Fatal(err)
		}
		// Exercise the same representation as a warm layer cache.
		data, err := json.Marshal(summary)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("privateSourceText")) {
			t.Fatal("cached raw source")
		}
		var cached LayerSummary
		if err := json.Unmarshal(data, &cached); err != nil {
			t.Fatal(err)
		}
		return &cached
	}
	base := layer(map[string]string{
		"app/main.mjs": "const privateSourceText = true;\n",
		"app/deps.js":  "// ../node_modules/.bun/nested@1.2.3/node_modules/nested/index.js\nvar bundled = true;\n",
	})
	maps := layer(map[string]string{
		"app/main.mjs.map": `{"version":3,"sources":["../node_modules/.bun/mapped@1.0.0/node_modules/mapped/index.js","../node_modules/.bun/unused@1.0.0/node_modules/unused/a.js"],"mappings":"IAAA"}`,
		"app/other.js.map": `{"version":3,"sources":["../node_modules/.bun/content@3.0.0/node_modules/content/index.js"],"sourcesContent":["var privateSourceText = 1;"]}`,
	})
	for _, tc := range []struct {
		name  string
		upper map[string]string
		want  []string
	}{
		{"split layers", nil, []string{"mapped@1.0.0", "content@3.0.0", "nested@1.2.3"}},
		{"manifest duplicate", map[string]string{"app/node_modules/nested/package.json": `{"name":"nested","version":"1.2.3"}`}, []string{"mapped@1.0.0", "content@3.0.0", "nested@1.2.3"}},
		{"deleted script", map[string]string{"app/.wh.main.mjs": ""}, []string{"content@3.0.0", "nested@1.2.3"}},
		{"shorter replacement", map[string]string{"app/main.mjs": "x()"}, []string{"content@3.0.0", "nested@1.2.3"}},
		{"removed maps", map[string]string{"app/.wh.main.mjs.map": "", "app/other.js.map": "{}"}, []string{"nested@1.2.3"}},
		{"opaque directory", map[string]string{"app/.wh..wh..opq": ""}, nil},
		{"shadowed directory", map[string]string{"app": "unrelated"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _, err := Compose([]*LayerSummary{layer(tc.upper), maps, base}, ComposeOptions{SourceType: "container"})
			if err != nil {
				t.Fatal(err)
			}
			var doc BOM
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != len(tc.want) {
				t.Fatalf("got %d packages, want %v", len(doc.Components), tc.want)
			}
			for _, pkg := range tc.want {
				if !bytes.Contains(data, []byte("pkg:npm/"+pkg)) {
					t.Errorf("missing %s", pkg)
				}
			}
			if len(tc.want) > 0 && !bytes.Contains(data, []byte("bomscan:bundled-js")) {
				t.Fatal("missing bundled JavaScript provenance")
			}
		})
	}
}

func TestBundleReplacedByDirectory(t *testing.T) {
	layer := func(entries ...tar.Header) *LayerSummary {
		t.Helper()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		const code = "// ../node_modules/.bun/nested@1.2.3/node_modules/nested/index.js\nvar bundled = true;\n"
		for _, entry := range entries {
			if entry.Typeflag == tar.TypeReg {
				entry.Size = int64(len(code))
			}
			if err := tw.WriteHeader(&entry); err != nil {
				t.Fatal(err)
			}
			if entry.Size != 0 {
				if _, err := tw.Write([]byte(code)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		summary, err := ScanOCILayer(t.Context(), static.NewLayer(buf.Bytes(), types.OCIUncompressedLayer))
		if err != nil {
			t.Fatal(err)
		}
		return summary
	}
	base := layer(
		tar.Header{Name: "app/foo.js", Typeflag: tar.TypeReg},
		tar.Header{Name: "app/other.mjs", Typeflag: tar.TypeLink, Linkname: "app/foo.js"},
	)
	top := layer(
		tar.Header{Name: "app/", Typeflag: tar.TypeDir},
		tar.Header{Name: "app/foo.js/", Typeflag: tar.TypeDir},
	)
	data, _, err := Compose([]*LayerSummary{top, base}, ComposeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("/app/foo.js")) || !bytes.Contains(data, []byte("/app/other.mjs")) {
		t.Fatalf("expected evidence only at surviving hard link, got %s", data)
	}
}
