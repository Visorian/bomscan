package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

const sourceNames = `["../node_modules/.bun/first@1.2.3/node_modules/first/index.js","../node_modules/.bun/second@2.3.4/node_modules/second/main.js"]`

func scanEntry(t *testing.T, s *Scanner, name, data string) *Artifact {
	t.Helper()
	a, err := s.Scan(t.Context(), name, int64(len(data)), strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestLayerMappedSourcesUseSurvivingScript(t *testing.T) {
	const name = "app/out.mjs"
	// Line 1, source 0 has columns 2 and 1, source 1 only has column 2.
	// Line 2 references source 1 at column 0.
	const sourceMap = `{"version":3,"file":"out.mjs","sources":` + sourceNames + `,"mappings":";EAAA,DAAA,CCAA;AAAA"}`
	var s Scanner
	fact := scanEntry(t, &s, name+".map", sourceMap)
	encoded, err := json.Marshal(fact)
	if err != nil {
		t.Fatal(err)
	}
	var cached Artifact
	if err := json.Unmarshal(encoded, &cached); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script  string
		first, second bool
	}{
		{"missing", "", false, false},
		{"wrong line", "xxxxxxxx", false, false},
		{"outside column", "\nx", false, false},
		{"UTF-16", "\n😀", true, false},
		{"both fit", "\n😀x", true, true},
		{"later line", "\n\nx", false, true},
		{"bad UTF-8", "\n\xffxx", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := Document(map[string]*Artifact{name + ".map": &cached, name: scanEntry(t, &s, name, tc.script)})
			if err != nil {
				t.Fatal(err)
			}
			first := bytes.Contains(doc, []byte("pkg:npm/first@1.2.3"))
			second := bytes.Contains(doc, []byte("pkg:npm/second@2.3.4"))
			if first != tc.first || second != tc.second || (!tc.first && !tc.second && doc != nil) {
				t.Fatalf("unexpected evidence %s", doc)
			}
		})
	}
}

func TestLayerSourceMapValidityAndContent(t *testing.T) {
	var s Scanner
	const base = `{"version":3,"sources":` + sourceNames
	for _, tail := range []string{
		`}`, `,"mappings":"AAAA,!"}`, `,"mappings":"AAAA,AEAA"}`, `,"mappings":"AAAA"} trailing`,
	} {
		if got := scanEntry(t, &s, "out.js.map", base+tail); got != nil {
			t.Errorf("%s unexpectedly supported by %v", tail, got)
		}
	}
	src := strings.ReplaceAll(base, ".bun", `\u002ebun`) + `,"sourcesContent":["privateSourceText","  "],"mappings":"AAAA,!"}`
	const js = "// ../node_modules/.bun/second@2.3.4/node_modules/second/code.js\nlet privateScriptText = 1;"
	files := map[string]*Artifact{"out.js.map": scanEntry(t, &s, "out.js.map", src), "elsewhere.cjs": scanEntry(t, &s, "elsewhere.cjs", js)}
	cache, err := json.Marshal(files)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cache, []byte("private")) || bytes.Contains(cache, []byte("AAAA")) {
		t.Fatalf("cache retains raw inputs %s", cache)
	}
	doc, err := Document(files)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(doc, []byte("source-map-content")) || !bytes.Contains(doc, []byte("bun-module-boundary")) || bytes.Contains(doc, []byte("source-map-mapping")) {
		t.Fatalf("unexpected content or boundary evidence %s", doc)
	}
}

func TestLayerLargeScriptUsesStreamingUTF16(t *testing.T) {
	var s Scanner
	first := "\n'\xf0"
	second := "\x9f\x98\x80'\n" + strings.Repeat("x", reuseLimit)
	src := io.MultiReader(strings.NewReader(first), strings.NewReader(second))
	js, err := s.Scan(t.Context(), "out.js", int64(len(first)+len(second)), src)
	if err != nil {
		t.Fatal(err)
	}
	fact := scanEntry(t, &s, "out.js.map", `{"version":3,"sources":`+sourceNames+`,"mappings":";GAAA,CCAA"}`)
	doc, err := Document(map[string]*Artifact{"out.js": js, "out.js.map": fact})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(doc, []byte("pkg:npm/first@1.2.3")) || bytes.Contains(doc, []byte("pkg:npm/second@2.3.4")) {
		t.Fatalf("split rune counted incorrectly %s", doc)
	}
}

func TestLayerReaderBoundaries(t *testing.T) {
	var s Scanner
	reader := strings.NewReader("unrelated")
	if a, err := s.Scan(t.Context(), "app.css.map", 9, reader); a != nil || err != nil || reader.Len() != 9 {
		t.Fatal("non-JavaScript input was consumed")
	}
	large, err := s.Scan(t.Context(), "app.js.map", maxMapBytes+1, reader)
	if err != nil || reader.Len() != 9 {
		t.Fatalf("oversized map must be skipped until composition: %v", err)
	}
	if _, err := Document(map[string]*Artifact{"app.js.map": large}); err == nil {
		t.Fatal("accepted a visible oversized map")
	}
	if _, err := s.Scan(t.Context(), "app.js", 10, reader); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated layer entry returned %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Scan(ctx, "app.js", 1, reader); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scan returned %v", err)
	}
}

func TestLayerMappedSourceUsesVisibleMapName(t *testing.T) {
	var s Scanner
	js := scanEntry(t, &s, "different.js", "code")
	sourceMap := scanEntry(t, &s, "out.js.map", `{"version":3,"sources":`+sourceNames+`,"file":"out.js","mappings":"AAAA"}`)
	for _, name := range []string{"different.js", "out.js"} {
		doc, err := Document(map[string]*Artifact{name: js, name + ".map": sourceMap})
		if err != nil {
			t.Fatal(err)
		}
		if (len(doc) != 0) != (name == "out.js") {
			t.Fatalf("unexpected evidence for %s.map: %s", name, doc)
		}
	}
}
