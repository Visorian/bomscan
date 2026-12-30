package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/shim"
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

func TestInstalledVersionsCompleteShippedEvidence(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	const body = `{"version":3,"sources":["../node_modules/lib/a.js","../node_modules/twice/a.js"],"sourcesContent":["let a","let b"]}`
	if err := w.WriteHeader(&tar.Header{Name: "dist/a.js.map", Mode: 0644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want []string
	}{
		{"dist.tar", nil},
		{"", nil},
		{`{"versions":{"lib":["1.2.3"],"twice":["1.0.0","2.0.0"],"unused":["1.0.0"]}}`, []string{"pkg:npm/lib@1.2.3"}},
		{`{"versions":{"lib":["1.2.3"]},"copied":["dist/other.js"]}`, []string{"pkg:npm/lib@1.2.3"}},
		{`{"versions":{"lib":["1.2.3"]},"copied":["dist/a.js"]}`, nil},
	} {
		data, err := process("tar", tc.name, b.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Components []struct {
				PURL string `json:"purl"`
			} `json:"components"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range doc.Components {
			got = append(got, c.PURL)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if _, err := process("tar", `{"versions":[]}`, b.Bytes()); err == nil {
		t.Error("accepted malformed versions")
	}
}

func TestScanExecutableMatchesTarArtifact(t *testing.T) {
	payload := []byte("plain executable bytes")
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "bin/demo", Mode: 0o755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	want, err := scanArtifact(buf.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := scanExecutable("bin/demo", payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("scanExecutable output differs from tar scan:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if _, err := scanExecutable("../escape", payload); err == nil {
		t.Fatal("expected invalid path error")
	}
}

func TestRuntimeScanMultipleExecutables(t *testing.T) {
	executable := func(name, version, sdk, shared string) []byte {
		t.Helper()
		listing := []byte(`{"Name":"lib","Module":{"Path":"example.org/shared","Version":"` + shared + `"}}
{"Name":"main","ImportPath":"example.org/` + name + `","Module":{"Path":"example.org/` + name + `","Main":true}}`)
		data, err := shim.GoBuildELF(shim.GoBuild{
			Args: []string{"build", "-o", name, "."}, RunID: shim.RunID(0, 0), WorkDir: "/src",
			GoVersion: sdk, GOOS: "linux", GOARCH: "amd64", CGOEnabled: "0", MainVersion: version,
		}, listing)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	smallELF := executable("app", "v1.0.0", "go1.27.5", "v1.0.0")
	// The cataloger used to reject files above 160 MiB in browser builds.
	largeELF := make([]byte, 161<<20)
	copy(largeELF, executable("helper", "v2.0.0", "go1.26.6", "v2.0.0"))
	apkDB := "P:ca-certificates\nV:20261020-r0\nA:x86_64\nL:MPL-2.0\n\n"
	osRelease := "ID=alpine\nVERSION_ID=3.25.0\nPRETTY_NAME=\"Alpine Linux v3.25\"\n"

	var buf bytes.Buffer
	buf.Grow(len(largeELF) + 1<<20)
	w := tar.NewWriter(&buf)
	add := func(name string, mode int64, body []byte) {
		t.Helper()
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	add("etc/os-release", 0o644, []byte(osRelease))
	add("lib/apk/db/installed", 0o644, []byte(apkDB))
	add("bin/app", 0o755, smallELF)
	add("usr/local/bin/helper", 0o755, largeELF)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := process("runtime", "{}", buf.Bytes())
	if err != nil {
		t.Fatalf("runtime scan failed: %v", err)
	}
	var doc struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range doc.Components {
		got[c.Name+"@"+c.Version]++
	}
	for _, want := range []string{
		"alpine@3.25.0",
		"ca-certificates@20261020-r0",
		"stdlib@go1.27.5",
		"stdlib@go1.26.6",
		"example.org/app@v1.0.0",
		"example.org/helper@v2.0.0",
		"example.org/shared@v1.0.0",
		"example.org/shared@v2.0.0",
	} {
		if got[want] != 1 {
			t.Errorf("expected component %s count 1, got %d (all: %v)", want, got[want], got)
		}
	}
}
