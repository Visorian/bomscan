package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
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
