package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"testing"
)

func TestLaterCopyTakesPriorityWithoutChangingFilesystemDigest(t *testing.T) {
	const earlier = "app/node_modules/a/node_modules/db/package.json"
	const later = "app/node_modules/z/node_modules/db/package.json"
	const body = `{"name":"db","version":"1.0.0"}`
	scan := func(opts string, paths ...string) (string, string) {
		t.Helper()
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, name := range paths {
			if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		result, err := process("runtime", opts, b.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		type ref struct {
			ID string `json:"bom-ref"`
		}
		var doc struct {
			Components []ref `json:"components"`
			Metadata   struct {
				Component ref `json:"component"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(result, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Components) != 1 {
			t.Fatalf("expected one deduplicated package, got %d", len(doc.Components))
		}
		return doc.Components[0].ID, doc.Metadata.Component.ID
	}
	want, _ := scan("{}", later)
	before, original := scan("{}", earlier, later)
	got, digest := scan(`{"copied":["`+later+`"]}`, earlier, later)
	if got != want || got == before {
		t.Errorf("first occurrence = %s, want later COPY (%s), earlier install was %s", got, want, before)
	}
	if digest == "" || digest != original {
		t.Errorf("filesystem identity changed from %s to %s", original, digest)
	}
}
