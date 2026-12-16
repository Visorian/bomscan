//go:build linux

package bundle_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/bundle"
)

const evidencePath = "usr/share/sbom/bomscan-bundled.cdx.json"

func TestRecordUsesRetainedArtifactEvidence(t *testing.T) {
	files := map[string]string{
		"app/worker.mjs": "const text = `\n// ../../node_modules/.bun/template-fake@1.0.0/node_modules/template-fake/index.js\nvar notCode = true;\n`;\n" +
			"const escaped = \"\\\n// ../../node_modules/.bun/string-fake@1.0.0/node_modules/string-fake/index.js\\\n\";\n" +
			"/*\n// ../../node_modules/.bun/comment-fake@1.0.0/node_modules/comment-fake/index.js\nvar notCode = true;\n*/\n" +
			"const matcher = /['\"`]/g;\n" +
			"// ../../node_modules/.bun/@dagrejs+dagre@3.0.0/node_modules/@dagrejs/dagre/dist/dagre.js\nvar require_dagre = function() {};\n" +
			"// ../../node_modules/.bun/@dagrejs+dagre@3.0.0/node_modules/@dagrejs/dagre/dist/dagre.js\nvar another = true;\n" +
			"// ../../node_modules/.bun/drizzle-orm@1.0.0-rc.5+d23d04e34fb5c0ad/node_modules/drizzle-orm/entity.js\nvar entityKind = Symbol.for('drizzle:entityKind');\n" +
			"// ../../node_modules/.bun/external@2.0.0/node_modules/external/index.js\nvar external = true;\n" +
			"// ../../node_modules/.bun/unknown@latest/node_modules/unknown/index.js\nvar unknown = true;\n" +
			"// ../../node_modules/.bun/wrong@1.0.0/node_modules/another/index.js\nvar mismatch = true;\n" +
			"// ../../node_modules/.bun/empty-marker@1.0.0/node_modules/empty-marker/index.js\n",
		"app/node_modules/external/package.json": `{"name":"external","version":"2.0.0"}`,
		"app/mapped.mjs":                         "const retained = true;\n",
		"app/mapped.mjs.map":                     `{"version":3,"file":"mapped.mjs","sources":["../node_modules/.bun/map-kept@1.2.3/node_modules/map-kept/index.js","../node_modules/.bun/map-dead@1.2.4/node_modules/map-dead/index.js"],"mappings":"AAAA"}`,
		"app/content.js.map":                     `{"version":3,"sources":["../node_modules/.bun/map-content@2.0.0/node_modules/map-content/index.js","../node_modules/.bun/empty-content@2.0.0/node_modules/empty-content/index.js","../node_modules/.bun/metadata-only@2.0.0/node_modules/metadata-only/index.js"],"sourcesContent":["export const retained = true;","",null],"mappings":""}`,
		"app/empty.js.map":                       `{"version":3,"sources":["../node_modules/.bun/empty-map@1.0.0/node_modules/empty-map/index.js"],"mappings":""}`,
		"app/invalid.js.map":                     "{broken",
		"app/outside.mjs":                        "const present = true;",
		"app/outside.mjs.map":                    `{"version":3,"sources":["../node_modules/.bun/outside-map@1.0.0/node_modules/outside-map/index.js"],"mappings":"gEAAA"}`,
		"app/iife.mjs": "// ../node_modules/.bun/iife@1.0.0/node_modules/iife/index.js\n(() => {})();\n" +
			"// ../node_modules/.bun/after-iife@1.0.0/node_modules/after-iife/index.js\nvar next = true;\n",
		"app/recovery.mjs": "function f() {}\n/'/.test(x);\n" +
			"// ../node_modules/.bun/recovered@1.0.0/node_modules/recovered/index.js\nvar recovered = true;\n",
	}
	var previous []byte
	for range 2 {
		root := t.TempDir()
		for name, content := range files {
			writeFile(t, root, name, content)
		}
		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			Components []struct {
				PURL       string `json:"purl"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			} `json:"components"`
		}
		if err := json.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		expected := map[string]bool{"pkg:npm/%40dagrejs/dagre@3.0.0": false, "pkg:npm/drizzle-orm@1.0.0-rc.5": false, "pkg:npm/map-kept@1.2.3": false, "pkg:npm/map-content@2.0.0": false, "pkg:npm/iife@1.0.0": false, "pkg:npm/after-iife@1.0.0": false, "pkg:npm/recovered@1.0.0": false}
		for _, component := range document.Components {
			if _, ok := expected[component.PURL]; !ok {
				t.Errorf("unsupported package evidence: %s", component.PURL)
			}
			expected[component.PURL] = true
			found := false
			for _, property := range component.Properties {
				if property.Name == "bomscan:bundled-js" {
					found = true
					if !strings.Contains(property.Value, "/app/") {
						t.Errorf("missing final artifact location: %s", property.Value)
					}
				}
			}
			if !found {
				t.Errorf("missing evidence properties for %s", component.PURL)
			}
		}
		for purl, found := range expected {
			if !found {
				t.Errorf("missing package %s", purl)
			}
		}
		if previous != nil && !bytes.Equal(previous, data) {
			t.Fatal("evidence depends on host path or traversal order")
		}
		previous = data
		cataloged := []map[string]json.RawMessage{}
		for purl := range expected {
			encoded, _ := json.Marshal(purl)
			cataloged = append(cataloged, map[string]json.RawMessage{
				"purl":       encoded,
				"cpe":        json.RawMessage(`"preserve-scanner-identity"`),
				"properties": json.RawMessage(`[{"name":"syft:package:foundBy","value":"sbom-cataloger"}]`),
			})
		}
		encoded, err := json.Marshal(cataloged)
		if err != nil {
			t.Fatal(err)
		}
		catalogedFile := filepath.Join(t.TempDir(), "sbom.cdx.json")
		if err := os.WriteFile(catalogedFile, append(append([]byte(`{"bomFormat":"CycloneDX","components":`), encoded...), '}'), 0644); err != nil {
			t.Fatal(err)
		}
		if err := bundle.Merge(context.Background(), root, catalogedFile); err != nil {
			t.Fatal(err)
		}
		merged, err := os.ReadFile(catalogedFile)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(merged, []byte("preserve-scanner-identity")) != len(expected) ||
			!bytes.Contains(merged, []byte("bomscan:bundled-js")) || !bytes.Contains(merged, []byte("/app/worker.mjs")) {
			t.Fatalf("merge lost identities or final-file evidence: %s", merged)
		}
		if err := bundle.Merge(context.Background(), root, catalogedFile); err != nil {
			t.Fatal(err)
		}
		repeated, err := os.ReadFile(catalogedFile)
		if err != nil || !bytes.Equal(merged, repeated) {
			t.Fatalf("merge is not idempotent: %v", err)
		}
		if err := bundle.Record(context.Background(), root); err == nil {
			t.Fatal("reserved evidence overwritten")
		}
	}
}

func TestRecordCancellationPublishesNoEvidence(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "worker.mjs", "// ../node_modules/.bun/retained@1.0.0/node_modules/retained/index.js\nvar retained = true;\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bundle.Record(ctx, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, evidencePath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled record published evidence: %v", err)
	}
}

func TestRecordBoundaryMarkerAndSourceMapPrefilter(t *testing.T) {
	t.Run("marker spans 64 KiB read buffer boundary", func(t *testing.T) {
		root := t.TempDir()
		// Position "node_modules/.bun/" so it straddles byte 65536 (64 KiB).
		const marker = "node_modules/.bun/"
		realPad := (64 << 10) - len("const x = 1;") - len("\n// ../../") - 7
		realBundle := "const x = 1;" + strings.Repeat(" ", realPad) + "\n" +
			"// ../../node_modules/.bun/boundary-pkg@1.2.3/node_modules/boundary-pkg/index.js\nvar retained = true;\n"
		if idx := strings.Index(realBundle, marker); idx >= 64<<10 || idx+len(marker) <= 64<<10 {
			t.Fatalf("real marker does not span 64 KiB boundary: idx=%d", idx)
		}
		// Place a string-literal marker across the 64 KiB boundary; it must still pass through the lexer and be ignored.
		fakePad := (64 << 10) - len("const s = `") - len("\n// ../../") - 7
		fakeBundle := "const s = `" + strings.Repeat("b", fakePad) +
			"\n// ../../node_modules/.bun/fake-boundary@1.0.0/node_modules/fake-boundary/index.js\nvar notCode = true;\n`;\n"
		if idx := strings.Index(fakeBundle, marker); idx >= 64<<10 || idx+len(marker) <= 64<<10 {
			t.Fatalf("fake marker does not span 64 KiB boundary: idx=%d", idx)
		}
		writeFile(t, root, "app/boundary.mjs", realBundle)
		writeFile(t, root, "app/fake-boundary.mjs", fakeBundle)

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("pkg:npm/boundary-pkg@1.2.3")) {
			t.Fatalf("boundary marker missed: %s", data)
		}
		if bytes.Contains(data, []byte("fake-boundary")) {
			t.Fatalf("lexer failed to reject string-literal marker across boundary: %s", data)
		}
	})

	t.Run("non-Bun files produce no evidence file", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/plain.js", "export const plain = 42;\n")
		writeFile(t, root, "app/plain.js.map", `{"version":3,"file":"plain.js","sources":["../src/plain.ts"],"mappings":"AAAA"}`)
		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, evidencePath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no evidence file for non-Bun tree, got err=%v", err)
		}
	})

	t.Run("invalid generated UTF-8 skipped when zero sources qualify and rejected when one qualifies", func(t *testing.T) {
		invalidUTF8 := string([]byte{0xff, 0xfe, '\n'})

		// Zero eligible sources: skip generated-file UTF-8 validation and produce no file or error.
		rootSkip := t.TempDir()
		writeFile(t, rootSkip, "app/vendor.js", invalidUTF8)
		writeFile(t, rootSkip, "app/vendor.js.map", `{"version":3,"file":"vendor.js","sources":["../src/local.ts"],"mappings":"AAAA"}`)
		if err := bundle.Record(context.Background(), rootSkip); err != nil {
			t.Fatalf("expected non-eligible source map to skip invalid generated UTF-8, got: %v", err)
		}
		if _, err := os.Stat(filepath.Join(rootSkip, evidencePath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no evidence file when zero sources qualify, got err=%v", err)
		}

		// Eligible source present: existing generated-file UTF-8 validation must still reject it.
		rootFail := t.TempDir()
		writeFile(t, rootFail, "app/vendor.js", invalidUTF8)
		writeFile(t, rootFail, "app/vendor.js.map", `{"version":3,"file":"vendor.js","sources":["../src/local.ts","../node_modules/.bun/bad-utf8@1.0.0/node_modules/bad-utf8/index.js"],"mappings":"AAAA,ACAA"}`)
		if err := bundle.Record(context.Background(), rootFail); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
			t.Fatalf("expected invalid UTF-8 error for eligible source map, got: %v", err)
		}
	})

	t.Run("eligible source map preserves original sourceIndex", func(t *testing.T) {
		root := t.TempDir()
		populateMixedBundleFixture(t, root)
		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(`\"sourceIndex\":1`)) {
			t.Fatalf("expected preserved original sourceIndex 1 in evidence: %s", data)
		}
		if !bytes.Contains(data, []byte("pkg:npm/left-pad@1.3.0")) || !bytes.Contains(data, []byte("pkg:npm/mapped-pkg@2.1.0")) {
			t.Fatalf("missing expected mixed-fixture packages: %s", data)
		}
	})
}

func TestRecordStreamsLargeAndComplexSourceMaps(t *testing.T) {
	t.Run("large Bun source map over 8 MiB records content and mapping evidence", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/server/index.mjs", "export const server = 1;\n")
		// Build a >9 MiB source map where source 0 is huge app code and source 1 is a Bun package.
		bigPadding := strings.Repeat("a", 9<<20)
		pkgSource := "export const retained = 'large-map';\n"
		expectedHash := sha256.Sum256([]byte(pkgSource))
		mapBody := fmt.Sprintf(
			`{"version":3,"file":"index.mjs","sources":["../src/big.ts","../node_modules/.bun/big-bundle@4.2.0/node_modules/big-bundle/index.js"],"sourcesContent":[%q,%q],"mappings":"AAAA,ACAA"}`,
			bigPadding, pkgSource,
		)
		writeFile(t, root, "app/server/index.mjs.map", mapBody)

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatalf("large Bun source map failed: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("pkg:npm/big-bundle@4.2.0")) {
			t.Fatalf("missing big-bundle package: %s", data)
		}
		if !bytes.Contains(data, []byte(hex.EncodeToString(expectedHash[:]))) {
			t.Fatalf("missing expected content SHA-256: %s", data)
		}
		if !bytes.Contains(data, []byte(`\"kind\":\"source-map-mapping\"`)) || !bytes.Contains(data, []byte(`\"sourceIndex\":1`)) {
			t.Fatalf("missing mapping evidence for sourceIndex 1: %s", data)
		}
	})

	t.Run("large non-Bun source map over 8 MiB succeeds without evidence", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/node_modules/mermaid/dist/mermaid.min.js", "export const m = 1;\n")
		bigPadding := strings.Repeat("x", 9<<20)
		mapBody := fmt.Sprintf(
			`{"version":3,"file":"mermaid.min.js","sources":["../src/mermaid.ts"],"sourcesContent":[%q],"mappings":"AAAA"}`,
			bigPadding,
		)
		writeFile(t, root, "app/node_modules/mermaid/dist/mermaid.min.js.map", mapBody)

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatalf("large non-Bun source map failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(root, evidencePath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no evidence file for non-Bun source map, got err=%v", err)
		}
	})

	t.Run("key order, duplicate keys, and unicode escape parity with encoding/json", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/out.mjs", "export const u = 1;\n")
		// Raw JSON string literal exercising escapes, surrogate pair, lone surrogates, and invalid raw UTF-8 byte.
		rawContentLiteral := append([]byte(`"line1\n\t\r\b\f\/\"\\\u0041\uD83D\uDE00\uD83D\uDC00\uD83D\u0042`), 0xc3, '"')
		var decodedByStdlib string
		if err := json.Unmarshal(rawContentLiteral, &decodedByStdlib); err != nil {
			t.Fatalf("encoding/json failed on test literal: %v", err)
		}
		wantSum := sha256.Sum256([]byte(decodedByStdlib))

		// Put mappings and sourcesContent before sources/version, include duplicate version/sources where last wins,
		// and include a Unicode NBSP-only source that must be ignored as whitespace-only.
		var mapBuf bytes.Buffer
		mapBuf.WriteString(`{"mappings":"AAAA,ACAA","sourcesContent":[`)
		mapBuf.Write(rawContentLiteral)
		mapBuf.WriteString(`,"\u00A0 \t\n"],"version":2,"sources":["../node_modules/.bun/old@1.0.0/node_modules/old/index.js"],"version":3,"file":"out.mjs","sources":["../node_modules/.bun/uni-pkg@1.0.0/node_modules/uni-pkg/index.js","../node_modules/.bun/ws-only@1.0.0/node_modules/ws-only/index.js"]}`)
		if err := os.MkdirAll(filepath.Join(root, "app"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "app/out.mjs.map"), mapBuf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("pkg:npm/uni-pkg@1.0.0")) {
			t.Fatalf("missing uni-pkg: %s", data)
		}
		if !bytes.Contains(data, []byte(hex.EncodeToString(wantSum[:]))) {
			t.Fatalf("streamed SHA-256 diverged from encoding/json: want %s in %s", hex.EncodeToString(wantSum[:]), data)
		}
		if bytes.Contains(data, []byte("old@1.0.0")) {
			t.Fatalf("earlier duplicate sources key leaked: %s", data)
		}
		if bytes.Contains(data, []byte(`\"kind\":\"source-map-content\",\"source\":\"../node_modules/.bun/ws-only@1.0.0`)) {
			t.Fatalf("whitespace-only Unicode sourcesContent recorded as content evidence: %s", data)
		}
	})

	t.Run("duplicate scalar null preserves prior value and mixed-case keys match encoding/json", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/mismatched.mjs", "export const m = 1;\n")
		// "file":"other.mjs","file":null preserves "other.mjs" (matching encoding/json),
		// so matchingFile must reject mapping evidence.
		writeFile(t, root, "app/mismatched.mjs.map",
			`{"version":3,"file":"other.mjs","file":null,"sources":["../node_modules/.bun/mismatch-pkg@1.0.0/node_modules/mismatch-pkg/index.js"],"mappings":"AAAA"}`)

		writeFile(t, root, "app/preserved.mjs", "export const p = 1;\n")
		// Trailing scalar nulls on version and mappings preserve prior valid values;
		// mixed-case field names match encoding/json's case-insensitive struct tags.
		writeFile(t, root, "app/preserved.mjs.map",
			`{"Version":3,"version":null,"File":"preserved.mjs","Sources":["../node_modules/.bun/mixed-case@1.2.3/node_modules/mixed-case/index.js"],"SourcesContent":["export const kept = 1;"],"Mappings":"AAAA","mappings":null}`)

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("mismatch-pkg")) {
			t.Fatalf("duplicate null cleared mismatched file and emitted false mapping evidence: %s", data)
		}
		if !bytes.Contains(data, []byte("pkg:npm/mixed-case@1.2.3")) ||
			!bytes.Contains(data, []byte(`\"kind\":\"source-map-content\"`)) ||
			!bytes.Contains(data, []byte(`\"kind\":\"source-map-mapping\"`)) {
			t.Fatalf("missing expected evidence for mixed-case / scalar-null-preserved map: %s", data)
		}
	})

	t.Run("malformed VLQ across chunk boundary discards mapping evidence while keeping content", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/chunked.mjs", "export const c = 1;\n")
		// >4 KiB of valid segments referencing source 0, followed by an invalid 2-field segment ("AA").
		longValid := strings.Repeat("AAAA,", 1000) + "AA"
		mapBody := fmt.Sprintf(
			`{"version":3,"file":"chunked.mjs","sources":["../node_modules/.bun/chunk-vlq@1.0.0/node_modules/chunk-vlq/index.js"],"sourcesContent":["export const ok = true;"],"mappings":%q}`,
			longValid,
		)
		writeFile(t, root, "app/chunked.mjs.map", mapBody)

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(`\"kind\":\"source-map-content\"`)) {
			t.Fatalf("expected content evidence to be preserved: %s", data)
		}
		if bytes.Contains(data, []byte(`\"kind\":\"source-map-mapping\"`)) {
			t.Fatalf("malformed VLQ across chunk boundary leaked mapping evidence: %s", data)
		}
	})

	t.Run("oversized data URL source, duplicate sources null element, and deeply nested extension preserve evidence", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/ext.mjs", "export const ext = 1;\n")
		dataURL := "data:application/octet-stream;base64," + strings.Repeat("A", (1<<20)+128)
		deepExt := strings.Repeat("[", 100) + "1" + strings.Repeat("]", 100)
		mapBody := fmt.Sprintf(
			`{"version":3,"file":"ext.mjs","x_deep":%s,"sources":[%q,"../node_modules/.bun/after-data@1.0.0/node_modules/after-data/index.js"],"sourcesContent":[null,"export const kept = 1;"],"mappings":"AAAA,ACAA"}`,
			deepExt, dataURL,
		)
		writeFile(t, root, "app/ext.mjs.map", mapBody)

		// Duplicate sources array with a null element preserves the prior source at index 0 (encoding/json slice reuse).
		writeFile(t, root, "app/dup-null.mjs", "export const d = 1;\n")
		writeFile(t, root, "app/dup-null.mjs.map",
			`{"version":3,"file":"dup-null.mjs","sources":["../node_modules/.bun/slot-kept@2.0.0/node_modules/slot-kept/index.js"],"sources":[null],"sourcesContent":["export const slot = 2;"],"mappings":"AAAA"}`)

		// Duplicate sources shrink-and-regrow: ["a", bunSource], ["b"], [null, null]
		// matches encoding/json's retained backing slice and keeps bunSource at index 1.
		writeFile(t, root, "app/shrink-regrow.mjs", "export const r = 1;\n")
		writeFile(t, root, "app/shrink-regrow.mjs.map",
			`{"version":3,"file":"shrink-regrow.mjs","sources":["a","../node_modules/.bun/regrow-kept@3.0.0/node_modules/regrow-kept/index.js"],"sources":["b"],"sources":[null,null],"sourcesContent":[null,"export const regrown = 3;"],"mappings":"AAAA,ACAA"}`)

		// Duplicate sources cleared by [] drops the backing slice so a later [null, null] recovers nothing.
		writeFile(t, root, "app/empty-reset.mjs", "export const e = 1;\n")
		writeFile(t, root, "app/empty-reset.mjs.map",
			`{"version":3,"file":"empty-reset.mjs","sources":["a","../node_modules/.bun/empty-dropped@4.0.0/node_modules/empty-dropped/index.js"],"sources":[],"sources":[null,null],"sourcesContent":[null,"export const dropped = 4;"],"mappings":"AAAA,ACAA"}`)

		// Oversized (>1 MiB) qualifying Bun source with a long virtual-path suffix still retains exact evidence.
		longQualifying := "../node_modules/.bun/long-qual@5.0.0/node_modules/long-qual/" + strings.Repeat("seg/", 265_000) + "index.js"
		writeFile(t, root, "app/long-qual.mjs", "export const q = 1;\n")
		writeFile(t, root, "app/long-qual.mjs.map", fmt.Sprintf(
			`{"version":3,"file":"long-qual.mjs","sources":[%q],"sourcesContent":["export const big = 5;"],"mappings":"AAAA"}`,
			longQualifying,
		))

		// Oversized (>1 MiB) Bun store identity (long prerelease) and >1 MiB file value resolving to the generated file both keep content and mapping evidence.
		longPreVersion := "1.0.0-" + strings.Repeat("a", (1<<20)+8192)
		longStoreSource := "../node_modules/.bun/long-store@" + longPreVersion + "/node_modules/long-store/index.js"
		longMatchingFile := strings.Repeat("./", 530_000) + "long-store.mjs"
		writeFile(t, root, "app/long-store.mjs", "export const s = 1;\n")
		writeFile(t, root, "app/long-store.mjs.map", fmt.Sprintf(
			`{"version":3,"file":%q,"file":null,"sources":[%q],"sourcesContent":["export const store = 6;"],"mappings":"AAAA"}`,
			longMatchingFile, longStoreSource,
		))

		// Oversized (>1 MiB) mismatched file still suppresses mapping evidence.
		longMismatchFile := strings.Repeat("./", 530_000) + "other.mjs"
		writeFile(t, root, "app/long-mismatch.mjs", "export const m = 1;\n")
		writeFile(t, root, "app/long-mismatch.mjs.map", fmt.Sprintf(
			`{"version":3,"file":%q,"sources":["../node_modules/.bun/long-mismatch@7.0.0/node_modules/long-mismatch/index.js"],"mappings":"AAAA"}`,
			longMismatchFile,
		))

		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(root, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("pkg:npm/after-data@1.0.0")) || !bytes.Contains(data, []byte(`\"sourceIndex\":1`)) {
			t.Fatalf("missing after-data evidence after >1 MiB data URL / deep extension: %s", data)
		}
		if !bytes.Contains(data, []byte("pkg:npm/slot-kept@2.0.0")) || !bytes.Contains(data, []byte(`\"kind\":\"source-map-content\"`)) {
			t.Fatalf("duplicate sources null element dropped retained slot evidence: %s", data)
		}
		if !bytes.Contains(data, []byte("pkg:npm/regrow-kept@3.0.0")) {
			t.Fatalf("duplicate sources shrink-and-regrow dropped retained slot evidence: %s", data)
		}
		if bytes.Contains(data, []byte("pkg:npm/empty-dropped@4.0.0")) {
			t.Fatalf("duplicate sources cleared by [] unexpectedly retained prior slot evidence: %s", data)
		}
		if !bytes.Contains(data, []byte("pkg:npm/long-qual@5.0.0")) || !bytes.Contains(data, []byte(longQualifying)) {
			t.Fatalf("oversized qualifying Bun source lost its evidence")
		}
		if !bytes.Contains(data, []byte("pkg:npm/long-store@"+longPreVersion)) || !bytes.Contains(data, []byte(`\"generatedPath\":\"/app/long-store.mjs\"`)) {
			t.Fatalf("oversized Bun store identity or oversized matching file lost evidence")
		}
		if bytes.Contains(data, []byte("pkg:npm/long-mismatch@7.0.0")) {
			t.Fatalf("oversized mismatched file unexpectedly produced mapping evidence")
		}
	})

	t.Run("trailing garbage after valid JSON object produces no evidence", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "app/trailing.mjs", "export const x = 1;\n")
		writeFile(t, root, "app/trailing.mjs.map", `{"version":3,"sources":["../node_modules/.bun/trail@1.0.0/node_modules/trail/index.js"],"sourcesContent":["x"],"mappings":"AAAA"} trailing`)
		if err := bundle.Record(context.Background(), root); err != nil {
			t.Fatalf("unexpected error on malformed trailing JSON: %v", err)
		}
		if _, err := os.Stat(filepath.Join(root, evidencePath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no evidence file for malformed map, got err=%v", err)
		}
	})

	t.Run("source map exceeding 128 MiB hard ceiling fails explicitly", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "app/huge.js.map")
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate((128 << 20) + 1); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		err = bundle.Record(context.Background(), root)
		if err == nil || !strings.Contains(err.Error(), "evidence limit") {
			t.Fatalf("expected evidence limit error for >128 MiB map, got: %v", err)
		}
	})
}

func writeFile(t testing.TB, root, name, content string) {
	t.Helper()
	target := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func populateMixedBundleFixture(tb testing.TB, root string) {
	tb.Helper()
	nonBunChunk := strings.Repeat("export function helper(a, b) { const s = \"hello/world\"; return a + b + s.length; }\n", 250)
	nonBunMappings := strings.Repeat("AAAA,OAAO,SAAS,MAAM,CAAC,CAAC,EAAE,CAAC,EAAE;", 150)
	var nonBunSources strings.Builder
	nonBunSources.WriteString("[")
	for i := range 25 {
		if i > 0 {
			nonBunSources.WriteByte(',')
		}
		fmt.Fprintf(&nonBunSources, `"../src/module-%d.ts"`, i)
	}
	nonBunSources.WriteString("]")
	for i := range 150 {
		jsName := fmt.Sprintf("app/chunks/chunk-%03d.js", i)
		writeFile(tb, root, jsName, nonBunChunk)
		if i < 60 {
			mapContent := fmt.Sprintf(`{"version":3,"file":"chunk-%03d.js","sources":%s,"mappings":%q}`, i, nonBunSources.String(), nonBunMappings)
			writeFile(tb, root, jsName+".map", mapContent)
		}
	}
	writeFile(tb, root, "app/bun-entry.mjs",
		strings.Repeat("const pad = 1;\n", 100)+
			"// ../../node_modules/.bun/left-pad@1.3.0/node_modules/left-pad/index.js\nexport const lp = 1;\n")
	writeFile(tb, root, "app/bun-mapped.mjs", "export const mapped = 1;\n")
	writeFile(tb, root, "app/bun-mapped.mjs.map",
		`{"version":3,"file":"bun-mapped.mjs","sources":["../src/local.ts","../node_modules/.bun/mapped-pkg@2.1.0/node_modules/mapped-pkg/index.js"],"mappings":"AAAA,ACAA"}`)
}

func BenchmarkRecordMixedTree(b *testing.B) {
	root := b.TempDir()
	populateMixedBundleFixture(b, root)
	evidence := filepath.Join(root, evidencePath)
	b.ResetTimer()
	for range b.N {
		_ = os.Remove(evidence)
		if err := bundle.Record(context.Background(), root); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLayerAndFilesystemProduceSameEvidence(t *testing.T) {
	root := t.TempDir()
	var scanner bundle.Scanner
	artifacts := make(map[string]*bundle.Artifact)
	for name, text := range map[string]string{
		"app/out.cjs":         "// ../node_modules/.bun/example@1.2.3/node_modules/example/index.js\nlet retained=true;\n",
		"app/out.cjs.map":     `{"version":3,"file":"out.cjs","sources":["../node_modules/.bun/example@1.2.3/node_modules/example/index.js","../node_modules/.bun/dropped@1.2.3/node_modules/dropped/index.js"],"mappings":";AAAA;ACAA","sourcesContent":["let retained = true;",null]}`,
		"app/map-only.js.map": `{"version":3,"sources":["../node_modules/.bun/another@2.3.4/node_modules/another/index.js"],"sourcesContent":["let x = 1;"]}`,
	} {
		writeFile(t, root, name, text)
		fact, err := scanner.Scan(t.Context(), name, int64(len(text)), strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		artifacts[name] = fact
	}
	want, err := bundle.CollectDocument(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := bundle.Document(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || !bytes.Equal(got, want) {
		t.Fatalf("layer evidence differs from filesystem evidence\n%s\n%s", got, want)
	}
}
