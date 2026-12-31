package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/kernel"
)

func TestDepCacheGoProxyEndToEnd(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native dep-cache E2E tests with real Syft")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("native image builds require Linux")
	}
	syft, err := exec.LookPath(syft)
	if err != nil {
		t.Fatal(err)
	}
	base := os.Getenv("BOMSCAN_E2E_BASE")
	if base == "" {
		base = "alpine:3.22"
	}

	workspace := t.TempDir()
	binary := filepath.Join(workspace, "bomscan")
	compile := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	compile.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile real CLI: %v\n%s", err, out)
	}

	const modZipBody = `{"name":"cached-dep","version":"1.2.3","license":"MIT"}` + "\n"
	wantZipSHA := sha256.Sum256([]byte(modZipBody))
	wantZipHex := hex.EncodeToString(wantZipSHA[:])

	var upstreamGets atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/cacheddep/@v/v1.2.3.zip":
			upstreamGets.Add(1)
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write([]byte(modZipBody))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	// Controlled Dockerfile without --mount=type=cache that downloads from GOPROXY
	// (falling back to UPSTREAM when GOPROXY is unset, simulating default Go behavior)
	// and verifies the SHA-256 checksum of the downloaded artifact before installing it.
	ctxDir := filepath.Join(workspace, "ctx")
	if err := os.MkdirAll(ctxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	df := fmt.Sprintf(`FROM %s
ARG REV=1
ARG UPSTREAM=%s
ARG WANT_SHA=%s
RUN set -eu; \
  echo "rev=$REV" >/dev/null; \
  goproxy="${GOPROXY:-}"; \
  proxy_base="${goproxy%%,*}"; \
  if [ -z "$proxy_base" ]; then proxy_base="$UPSTREAM"; fi; \
  mkdir -p /app/node_modules/cached-dep; \
  wget -q -O /app/node_modules/cached-dep/package.json "$proxy_base/example.com/cacheddep/@v/v1.2.3.zip"; \
  echo "$WANT_SHA  /app/node_modules/cached-dep/package.json" | sha256sum -c - >/dev/null
`, base, upstream.URL, wantZipHex)
	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte(df), 0o644); err != nil {
		t.Fatal(err)
	}

	runCLI := func(cacheDir, outDir string, extra ...string) (receipt, []byte, string, error) {
		args := []string{"build", "--cache", cacheDir, "--output", outDir, "--syft", syft}
		args = append(args, extra...)
		args = append(args, ctxDir)
		cmd := exec.CommandContext(t.Context(), binary, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err != nil {
			return receipt{}, nil, stderr.String(), err
		}
		rawR, readErr := os.ReadFile(filepath.Join(outDir, "receipt.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		var r receipt
		if uErr := json.Unmarshal(rawR, &r); uErr != nil {
			t.Fatal(uErr)
		}
		sbomBytes, readErr := os.ReadFile(filepath.Join(outDir, "sbom.cdx.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		return r, sbomBytes, stderr.String(), nil
	}

	extractInventory := func(sbomBytes []byte) ([]string, []string) {
		var doc struct {
			Components []struct {
				BomRef  string `json:"bom-ref"`
				Type    string `json:"type"`
				Name    string `json:"name"`
				Version string `json:"version"`
				Purl    string `json:"purl"`
			} `json:"components"`
			Dependencies []struct {
				Ref       string   `json:"ref"`
				DependsOn []string `json:"dependsOn"`
			} `json:"dependencies"`
		}
		if err := json.Unmarshal(sbomBytes, &doc); err != nil {
			t.Fatal(err)
		}
		refs := make(map[string]string, len(doc.Components))
		pkgs := make([]string, 0, len(doc.Components))
		for _, c := range doc.Components {
			k := c.Type + "|" + c.Name + "|" + c.Version + "|" + c.Purl
			refs[c.BomRef] = k
			pkgs = append(pkgs, k)
		}
		sort.Strings(pkgs)
		var edges []string
		for _, d := range doc.Dependencies {
			from := refs[d.Ref]
			if from == "" {
				from = d.Ref
			}
			for _, dep := range d.DependsOn {
				to := refs[dep]
				if to == "" {
					to = dep
				}
				edges = append(edges, from+"->"+to)
			}
		}
		sort.Strings(edges)
		return pkgs, edges
	}

	cacheDir := filepath.Join(workspace, "cache")

	// 1. Disabled by default: downloads directly from upstream, unchanged behavior.
	upstreamGets.Store(0)
	offR1, offSBOM1, offStderr1, err := runCLI(cacheDir, filepath.Join(workspace, "out-off-1"), "--build-arg", "REV=off-1")
	if err != nil {
		t.Fatalf("disabled build failed: %v\n%s", err, offStderr1)
	}
	if upstreamGets.Load() != 1 {
		t.Fatalf("disabled build upstream gets = %d, want 1", upstreamGets.Load())
	}
	if strings.Contains(offStderr1, "dep-cache goproxy:") {
		t.Fatalf("disabled build unexpectedly started dep-cache proxy:\n%s", offStderr1)
	}

	// 2. Enable caching in Scope A and prime: hits upstream once and populates Scope A cache.
	//    Snapshot key differs from disabled build even with same REV so cache config changes
	//    never cross-reuse snapshots.
	upstreamGets.Store(0)
	primeR, primeSBOM, primeStderr, err := runCLI(cacheDir, filepath.Join(workspace, "out-on-prime"),
		"--dep-cache-goproxy-scope", "repo:org/alpha",
		"--dep-cache-goproxy-upstream", upstream.URL,
		"--build-arg", "REV=off-1",
	)
	if err != nil {
		t.Fatalf("primed build failed: %v\n%s", err, primeStderr)
	}
	if primeR.Build.SnapshotSHA256 == offR1.Build.SnapshotSHA256 {
		t.Fatalf("enabled dep-cache build reused disabled build's snapshot key %s", primeR.Build.SnapshotSHA256)
	}
	if upstreamGets.Load() != 1 {
		t.Fatalf("prime build upstream gets = %d, want 1", upstreamGets.Load())
	}

	// 3. Force RUN to execute again (REV=repeat-2) in Scope A: ZERO upstream downloads,
	//    exact filesystem digest, package inventory, and dependency-edge parity with disabled build!
	upstreamGets.Store(0)
	repeatOnR, repeatOnSBOM, repeatOnStderr, err := runCLI(cacheDir, filepath.Join(workspace, "out-on-repeat"),
		"--dep-cache-goproxy-scope", "repo:org/alpha",
		"--dep-cache-goproxy-upstream", upstream.URL,
		"--build-arg", "REV=repeat-2",
	)
	if err != nil {
		t.Fatalf("repeat enabled build failed: %v\n%s", err, repeatOnStderr)
	}
	if upstreamGets.Load() != 0 {
		t.Fatalf("primed repeat hit upstream %d times; want 0\nstderr:\n%s", upstreamGets.Load(), repeatOnStderr)
	}
	if !strings.Contains(repeatOnStderr, "dep-cache goproxy: hits=1 misses=0") {
		t.Fatalf("missing dep-cache hit log:\n%s", repeatOnStderr)
	}

	// Compare against disabled build at the same REV=repeat-2.
	upstreamGets.Store(0)
	repeatOffR, repeatOffSBOM, repeatOffStderr, err := runCLI(cacheDir, filepath.Join(workspace, "out-off-repeat"),
		"--build-arg", "REV=repeat-2",
	)
	if err != nil {
		t.Fatalf("repeat disabled build failed: %v\n%s", err, repeatOffStderr)
	}
	if upstreamGets.Load() != 1 {
		t.Fatalf("repeat disabled build upstream gets = %d, want 1", upstreamGets.Load())
	}
	if repeatOnR.FilesystemDigest != repeatOffR.FilesystemDigest {
		t.Fatalf("filesystem digest mismatch: on=%s off=%s", repeatOnR.FilesystemDigest, repeatOffR.FilesystemDigest)
	}
	onPkgs, onEdges := extractInventory(repeatOnSBOM)
	offPkgs, offEdges := extractInventory(repeatOffSBOM)
	primePkgs, primeEdges := extractInventory(primeSBOM)
	off1Pkgs, off1Edges := extractInventory(offSBOM1)
	if !slices.Equal(onPkgs, offPkgs) || !slices.Equal(onEdges, offEdges) ||
		!slices.Equal(primePkgs, off1Pkgs) || !slices.Equal(primeEdges, off1Edges) {
		t.Fatalf("inventory parity mismatch between caching on and off")
	}

	// 4. Second trust scope (Scope B) is isolated from Scope A and MUST hit upstream.
	upstreamGets.Store(0)
	scopeBR, _, scopeBStderr, err := runCLI(cacheDir, filepath.Join(workspace, "out-scope-b"),
		"--dep-cache-goproxy-scope", "repo:org/beta",
		"--dep-cache-goproxy-upstream", upstream.URL,
		"--build-arg", "REV=repeat-2",
	)
	if err != nil {
		t.Fatalf("scope B build failed: %v\n%s", err, scopeBStderr)
	}
	if upstreamGets.Load() != 1 {
		t.Fatalf("scope B unexpectedly read scope A cache: upstreamGets=%d, want 1", upstreamGets.Load())
	}
	if scopeBR.Build.SnapshotSHA256 == repeatOnR.Build.SnapshotSHA256 {
		t.Fatalf("scope B reused scope A snapshot key %s", scopeBR.Build.SnapshotSHA256)
	}

	// 5. Failed integrity check with caching enabled fails the build and publishes nothing.
	badOut := filepath.Join(workspace, "out-bad-checksum")
	if _, _, _, err := runCLI(cacheDir, badOut,
		"--dep-cache-goproxy-scope", "repo:org/alpha",
		"--dep-cache-goproxy-upstream", upstream.URL,
		"--build-arg", "REV=bad-sha",
		"--build-arg", "WANT_SHA="+strings.Repeat("0", 64),
	); err == nil {
		t.Fatal("build with mismatched package checksum unexpectedly succeeded")
	}
	assertNoPublishedOutput(t, workspace, badOut)
}

// crateRegistry serves an index with the crates lib and greet, which has a program that uses
// lib. It counts the downloads.
func crateRegistry(t *testing.T) (url string, checksums map[string]string, downloads func() int64) {
	t.Helper()
	checksums = make(map[string]string)
	crates, index := make(map[string][]byte), make(map[string]string)
	for name, files := range map[string]map[string]string{
		"lib": {"Cargo.toml": "[package]\nname = \"lib\"\nversion = \"1.0.0\"\n", "src/lib.rs": "pub fn text() -> &'static str { \"cached\" }\n"},
		"greet": {"Cargo.toml": "[package]\nname = \"greet\"\nversion = \"1.0.0\"\n[dependencies]\nlib = \"1\"\n",
			"src/main.rs": "extern crate lib;\nfn main() { println!(\"{}\", lib::text()) }\n"},
	} {
		var data bytes.Buffer
		gz := gzip.NewWriter(&data)
		archive := tar.NewWriter(gz)
		for file, content := range files {
			err := archive.WriteHeader(&tar.Header{Name: name + "-1.0.0/" + file, Mode: 0o644, Size: int64(len(content))})
			if err == nil {
				_, err = archive.Write([]byte(content))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(archive.Close(), gz.Close()); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data.Bytes())
		crates["/dl/"+name+"/1.0.0/download"], checksums[name] = data.Bytes(), hex.EncodeToString(sum[:])
		deps := ""
		if name == "greet" {
			deps = `{"name":"lib","req":"^1","features":[],"optional":false,"default_features":true,"target":null,"kind":"normal"}`
		}
		index[name] = fmt.Sprintf(`{"name":%q,"vers":"1.0.0","deps":[%s],"cksum":%q,"features":{},"yanked":false}`+"\n", name, deps, checksums[name])
	}
	var count atomic.Int64
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			fmt.Fprintf(w, `{"dl":%q}`, server.URL+"/dl")
		case "/3/l/lib", "/gr/ee/greet":
			fmt.Fprint(w, index[path.Base(r.URL.Path)])
		default:
			data, ok := crates[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			count.Add(1)
			_, _ = w.Write(data)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, checksums, count.Load
}

func TestDepCacheCratesEndToEnd(t *testing.T) {
	w := newRestrictedWorkers(t)
	base := "alpine:3.22"
	if override := os.Getenv("BOMSCAN_E2E_BASE"); override != "" {
		base = override
	}
	// The first cargo fetch of a stage gets a shallow clone, which only stubs can use. The
	// stages that compile or vendor offline need the engine to repeat it.
	dockerfile := "FROM " + base + ` AS tools
RUN command -v cargo || apk add --no-cache cargo
RUN printf '#!/bin/sh\nshift\nexec "$CARGO" build "$@"\n' > /usr/bin/cargo-direct && chmod 755 /usr/bin/cargo-direct
FROM tools AS source
COPY . /src
WORKDIR /src
FROM source AS fetched
RUN cargo fetch --locked
FROM fetched AS build
RUN cargo metadata --offline --locked --format-version 1 > /metadata
RUN cargo build --offline --locked
FROM fetched AS compiled
RUN cargo build --offline --locked && target/debug/app > /compiled
FROM fetched AS other
RUN cargo vendor --frozen /vendor && cargo clean --offline && NO_PROXY=localhost cargo build --frozen && cargo ci
RUN cat /vendor/lib/src/lib.rs > /vendored
FROM source AS subcommand
RUN cargo direct --locked && target/debug/app > /subcommand
FROM source AS install
RUN cargo install --root /usr/local greet && greet > /installed
FROM scratch
COPY --from=build /src/target/debug/app /src/Cargo.lock /metadata /
COPY --from=compiled /compiled /
COPY --from=other /vendored /src/Cargo.lock /vendor/
COPY --from=subcommand /subcommand /
COPY --from=install /installed /
`
	upstream, checksums, downloads := crateRegistry(t)
	const cratesIO = "registry+https://github.com/rust-lang/crates.io-index"
	lock := `# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "itoa",
 "lib",
]

[[package]]
name = "itoa"
version = "1.0.14"
source = "git+https://github.com/dtolnay/itoa?rev=1.0.14#7e6b2580b1ac3ad7d6f25887af01a09686c0ea5c"

[[package]]
name = "lib"
version = "1.0.0"
source = "` + cratesIO + `"
checksum = "` + checksums["lib"] + `"
`
	context := func(edit string) string {
		dir, err := os.MkdirTemp(w.workspace, "context-")
		if err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{
			"Dockerfile":         dockerfile,
			"Cargo.lock":         lock,
			"Cargo.toml":         "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nlib = \"1\"\nitoa = { git = \"https://github.com/dtolnay/itoa\", rev = \"1.0.14\" }\n",
			".cargo/config.toml": "[alias]\nci = \"build --locked --offline\"\n",
			"src/main.rs":        "// " + edit + "\nfn main() { println!(\"{} {}\", lib::text(), itoa::Buffer::new().format(42)) }\n",
		} {
			name = filepath.Join(dir, name)
			if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(data), 0o644)); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	const hits = "dep-cache crates: hits="
	flags := func(scope string) []string {
		return []string{"--dep-cache-crates-upstream", upstream, "--dep-cache-crates-scope", scope}
	}
	for _, step := range []struct {
		name, edit, scope string
		want              int64 // The downloads of lib and greet so far.
	}{
		{"first", "one", "repo:org/alpha", 2},
		{"edited", "two", "repo:org/alpha", 2},
		{"other scope", "one", "repo:org/beta", 4},
	} {
		b := w.buildContext(t, nil, context(step.edit), flags(step.scope)...)
		b.succeeded(t, kernel.MapHelpers, kernel.NetworkHost)
		if got := downloads(); got != step.want || !strings.Contains(b.logs, hits) {
			t.Errorf("%s: %d downloads, want %d\n%s", step.name, got, step.want, b.logs)
		}
		if !slices.Contains(b.purls, "pkg:cargo/lib@1.0.0") {
			t.Errorf("%s lists %v", step.name, b.purls)
		}
		for name, want := range map[string]string{
			"Cargo.lock": lock, "vendor/Cargo.lock": lock, "compiled": "cached 42\n", "subcommand": "cached 42\n", "installed": "cached\n",
			"vendor/vendored": "pub fn text() -> &'static str { \"cached\" }\n",
		} {
			if data, err := os.ReadFile(w.file(t, b, name)); err != nil || string(data) != want {
				t.Errorf("%s: %s = %q, %v", step.name, name, data, err)
			}
		}
		if data, err := os.ReadFile(w.file(t, b, "metadata")); err != nil || !strings.Contains(string(data), `"id":"`+cratesIO+`#lib@1.0.0"`) {
			t.Errorf("%s: metadata = %s, %v", step.name, data, err)
		}
	}
	manifest := batchManifest{SchemaVersion: batchManifestSchema, DepCacheCratesScope: "repo:org/alpha", DepCacheCratesUpstream: upstream}
	for _, edit := range []string{"one", "three", "four"} {
		dir := context(edit)
		manifest.Targets = append(manifest.Targets, batchTarget{ID: edit, Context: dir, Output: filepath.Join(dir, "out")})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(w.workspace, "batch.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, logs, err := w.run(t, nil, "build-batch", "--syft=", "--cache", w.cache, "--manifest", file); err != nil || strings.Count(logs, hits) != 2 || downloads() != 4 {
		t.Errorf("want one unchanged target and two without downloads: %d, %v\n%s", downloads(), err, logs)
	}

	// Nothing of a build can be in a layer: not its token, its address or its certificate.
	indexes := 0
	if err := filepath.WalkDir(filepath.Join(w.cache, "snapshots"), func(name string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(name)
		if bytes.Contains(data, []byte("http://bomscan:")) {
			t.Errorf("%s has the address of the cache", name)
		}
		for bytes.Contains(data, []byte("-----BEGIN CERTIFICATE-----")) {
			var block *pem.Block
			if block, data = pem.Decode(data); block == nil {
				break
			}
			if bytes.Contains(block.Bytes, []byte("bomscan")) {
				t.Errorf("%s has the certificate of the cache", name)
			}
		}
		if _, home, ok := strings.Cut(name, "/registry/index/"); ok && entry.Name() == "config.json" {
			indexes++
			if !strings.HasPrefix(home, "index.crates.io-") || string(data) != `{"dl":"https://static.crates.io/crates"}`+"\n" {
				t.Errorf("%s = %s", name, data)
			}
		}
		return err
	}); err != nil || indexes == 0 {
		t.Errorf("found %d indexes of crates.io: %v", indexes, err)
	}
}
