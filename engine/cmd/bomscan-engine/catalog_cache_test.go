package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

func TestCatalogCachePublicationAndRepair(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache")
	const document = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`
	gaps := coverage.Of([]string{"rpm-db"})
	var calls atomic.Int32
	var workers sync.WaitGroup
	for i := range 2 {
		workers.Go(func() {
			output := filepath.Join(root, string(rune('a'+i))+".json")
			_, report, err := cachedCatalog(t.Context(), cache, "key", output, func() (coverage.Report, error) {
				calls.Add(1)
				return gaps, os.WriteFile(output, []byte(document), 0600)
			})
			if err != nil || !reflect.DeepEqual(report, gaps) {
				t.Errorf("catalog coverage: %+v, %v", report, err)
			}
			data, err := os.ReadFile(output)
			if err != nil || string(data) != document {
				t.Errorf("catalog output: %q, %v", data, err)
			}
		})
	}
	workers.Wait()
	if calls.Load() != 1 {
		t.Fatal("concurrent catalogs executed more than once")
	}
	output := filepath.Join(root, "repaired.json")
	for file, content := range map[string]string{"sbom.cdx.json": "truncated", "coverage.json": `{"complete":true}`} {
		calls.Store(0)
		if err := os.WriteFile(filepath.Join(cache, "key", file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		hit, report, err := cachedCatalog(t.Context(), cache, "key", output, func() (coverage.Report, error) {
			calls.Add(1)
			return gaps, os.WriteFile(output, []byte(document), 0600)
		})
		if err != nil || hit || calls.Load() != 1 || !reflect.DeepEqual(report, gaps) {
			t.Fatalf("changed %s was not regenerated: hit=%t calls=%d coverage=%+v error=%v", file, hit, calls.Load(), report, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := cachedCatalog(ctx, cache, "key", filepath.Join(root, "cancelled.json"), func() (coverage.Report, error) {
		t.Error("cancelled catalog ran")
		return gaps, nil
	})
	if err != context.Canceled {
		t.Fatalf("cancelled lookup: %v", err)
	}
}

func TestCatalogKeyTracksToolBytesAndCachesIdentity(t *testing.T) {
	cache := t.TempDir()
	tool := filepath.Join(t.TempDir(), "syft")
	if err := os.WriteFile(tool, []byte("tool one"), 0600); err != nil {
		t.Fatal(err)
	}

	uncached, err := catalogKey(t.Context(), "", tool, "filesystem@one")
	if err != nil {
		t.Fatal(err)
	}
	beforeReads := binaryHashReads.Load()
	first, err := catalogKey(t.Context(), cache, tool, "filesystem@one")
	if err != nil {
		t.Fatal(err)
	}
	if first != uncached {
		t.Fatalf("cached catalogKey diverged from uncached: %s vs %s", first, uncached)
	}
	if delta := binaryHashReads.Load() - beforeReads; delta != 2 {
		t.Fatalf("expected 2 cold binary reads (engine + syft), got %d", delta)
	}

	// Warm hit avoids reading binary contents completely.
	warmReads := binaryHashReads.Load()
	again, err := catalogKey(t.Context(), cache, tool, "filesystem@one")
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatalf("warm catalogKey changed: %s -> %s", first, again)
	}
	if delta := binaryHashReads.Load() - warmReads; delta != 0 {
		t.Fatalf("warm catalogKey read %d binaries; want 0", delta)
	}

	// Corrupt cache entry recovers by rehashing.
	entries, err := filepath.Glob(filepath.Join(cache, "tool-hashes", "*.json"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected cached tool-hash entries, got %v, %v", entries, err)
	}
	if err := os.WriteFile(entries[0], []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	corruptReads := binaryHashReads.Load()
	repaired, err := catalogKey(t.Context(), cache, tool, "filesystem@one")
	if err != nil || repaired != first {
		t.Fatalf("corrupt cache recovery failed: key=%s err=%v", repaired, err)
	}
	if delta := binaryHashReads.Load() - corruptReads; delta != 1 {
		t.Fatalf("expected 1 rehash on single corrupt cache entry, got %d", delta)
	}

	// Replacing bytes in place invalidates the cached hash.
	if err := os.WriteFile(tool, []byte("tool two-longer"), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := catalogKey(t.Context(), cache, tool, "filesystem@one")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("modifying the cataloger reused its old identity")
	}

	// Atomic replacement with a new inode invalidates the cached hash even for equal size.
	replacement := filepath.Join(filepath.Dir(tool), "syft.new")
	if err := os.WriteFile(replacement, []byte("tool 333-longer"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, tool); err != nil {
		t.Fatal(err)
	}
	replaced, err := catalogKey(t.Context(), cache, tool, "filesystem@one")
	if err != nil {
		t.Fatal(err)
	}
	if replaced == second {
		t.Fatal("atomically replacing the cataloger reused its old identity")
	}

	third, err := catalogKey(t.Context(), cache, tool, "filesystem@two")
	if err != nil {
		t.Fatal(err)
	}
	if replaced == third {
		t.Fatal("changed filesystem reused the old identity")
	}

	// Fetch keys remain strictly distinct from build keys.
	fetchKey, err := fetchCatalogKey(t.Context(), cache, tool, "filesystem@two")
	if err != nil {
		t.Fatal(err)
	}
	if fetchKey == third {
		t.Fatal("fetch catalog key collided with build catalog key")
	}
}

func makeRegistryTestImage(t *testing.T, content string) v1.Image {
	return registryImageWithFile(t, "app/file.txt", content)
}

func registryImageWithFile(t *testing.T, filename, content string) v1.Image {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: filename, Mode: 0o644, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg.OS = "linux"
	cfg.Architecture = "amd64"
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestFetchSyftWithoutExportReusesCatalogAfterLayerEviction(t *testing.T) {
	for _, mode := range []string{"syft", "auto"} {
		t.Run(mode, func(t *testing.T) {
			checkCachedSyftFetch(t, mode)
		})
	}
}

func checkCachedSyftFetch(t *testing.T, mode string) {
	t.Helper()
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") {
			reads.Add(1)
		}
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://") + "/test/app:v1")
	if err != nil {
		t.Fatal(err)
	}
	img := registryImageWithFile(t, "var/lib/rpm/Packages", "production")
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	cache, syft := t.TempDir(), testFakeSyft(t)
	fetch := func() receipt {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out")
		var stdout bytes.Buffer
		if err := run(t.Context(), []string{"fetch", "--image", ref.Name(), "--cache", cache, "--output", out,
			"--no-export-image", "--cataloger", mode, "--syft", syft}, nil, &stdout, io.Discard); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(out, "image")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("unexpected OCI export, stat returned %v", err)
		}
		var rec receipt
		if err := json.Unmarshal(stdout.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	first := fetch()
	manifest, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cache, "oci", "blobs", "sha256", manifest.Layers[0].Digest.Hex)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(cache, "layer-catalogs")); err != nil {
		t.Fatal(err)
	}
	reads.Store(0)
	second := fetch()
	if first.SBOM.Cached || !second.SBOM.Cached || first.SBOM.SHA256 != second.SBOM.SHA256 || reads.Load() != 0 {
		t.Errorf("expected a verified catalog hit without downloading blobs, got %d blob reads and receipt %+v", reads.Load(), second)
	}
}

func TestFetchReusesCachedSBOMAndPreservesIndependentLayout(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/app:v1"
	ref, err := name.NewTag(repo)
	if err != nil {
		t.Fatal(err)
	}
	imgV1 := makeRegistryTestImage(t, "version-one")
	if err := remote.Write(ref, imgV1); err != nil {
		t.Fatal(err)
	}

	workspace := t.TempDir()
	cache := filepath.Join(workspace, "cache")
	callsLog := filepath.Join(workspace, "syft-calls.log")
	fakeSyft := filepath.Join(workspace, "fake-syft")
	writeFakeSyft := func(marker string) {
		t.Helper()
		script := "#!/usr/bin/env bash\nset -euo pipefail\n" +
			"echo " + marker + " >> " + callsLog + "\n" +
			"out=\"\"\n" +
			"for arg in \"$@\"; do\n" +
			"  case \"$arg\" in\n" +
			"    cyclonedx-json=*) out=\"${arg#cyclonedx-json=}\" ;;\n" +
			"  esac\n" +
			"done\n" +
			"printf '{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"type\":\"library\",\"name\":\"%s\"}]}\\n' " + marker + " > \"$out\"\n"
		if err := os.WriteFile(fakeSyft, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFakeSyft("syft-v1")

	runFetch := func(output string) receipt {
		t.Helper()
		var stdout, stderr bytes.Buffer
		err := run(t.Context(), []string{
			"fetch", "--image", repo, "--platform", "linux/amd64",
			"--cataloger", "syft", "--syft", fakeSyft, "--cache", cache, "--output", output,
		}, nil, &stdout, &stderr)
		if err != nil {
			t.Fatalf("fetch failed: %v\n%s", err, stderr.String())
		}
		var rec receipt
		if err := json.Unmarshal(stdout.Bytes(), &rec); err != nil {
			t.Fatalf("parse receipt: %v\n%s", err, stdout.String())
		}
		return rec
	}
	callCount := func() int {
		data, err := os.ReadFile(callsLog)
		if os.IsNotExist(err) {
			return 0
		}
		if err != nil {
			t.Fatal(err)
		}
		return len(strings.Split(strings.TrimSpace(string(data)), "\n"))
	}

	// 1. First fetch misses SBOM cache and runs Syft.
	out1 := filepath.Join(workspace, "out1")
	r1 := runFetch(out1)
	if r1.SBOM.Cached {
		t.Fatal("first fetch unexpectedly reported cached SBOM")
	}
	if callCount() != 1 {
		t.Fatalf("expected 1 Syft invocation, got %d", callCount())
	}

	// 2. Second fetch on same manifest hits SBOM cache without re-running Syft.
	out2 := filepath.Join(workspace, "out2")
	r2 := runFetch(out2)
	if !r2.SBOM.Cached {
		t.Fatal("repeat fetch did not reuse cached SBOM")
	}
	if r2.ImageDigest != r1.ImageDigest || r2.SBOM.SHA256 != r1.SBOM.SHA256 {
		t.Fatalf("cached fetch changed digest/SBOM: %+v vs %+v", r1, r2)
	}
	if callCount() != 1 {
		t.Fatalf("repeat fetch re-ran Syft: calls=%d", callCount())
	}

	// 3. Changing Syft invalidates the cached fetch SBOM.
	writeFakeSyft("syft-v2")
	out3 := filepath.Join(workspace, "out3")
	r3 := runFetch(out3)
	if r3.SBOM.Cached {
		t.Fatal("changing Syft reused cached fetch SBOM")
	}
	if callCount() != 2 {
		t.Fatalf("expected 2 Syft invocations after tool change, got %d", callCount())
	}

	// 4. Changing selected manifest invalidates the cached fetch SBOM.
	imgV2 := makeRegistryTestImage(t, "version-two")
	if err := remote.Write(ref, imgV2); err != nil {
		t.Fatal(err)
	}
	out4 := filepath.Join(workspace, "out4")
	r4 := runFetch(out4)
	if r4.SBOM.Cached || r4.ImageDigest == r1.ImageDigest {
		t.Fatalf("changed manifest did not trigger fresh fetch: %+v", r4)
	}
	if callCount() != 3 {
		t.Fatalf("expected 3 Syft invocations after manifest change, got %d", callCount())
	}

	// 5. Published OCI layout replays independently after deleting the engine cache.
	if err := os.RemoveAll(cache); err != nil {
		t.Fatal(err)
	}
	idx, err := layout.ImageIndexFromPath(filepath.Join(out2, "image"))
	if err != nil {
		t.Fatalf("open published OCI layout after deleting cache: %v", err)
	}
	manifest, err := idx.IndexManifest()
	if err != nil || len(manifest.Manifests) != 1 || manifest.Manifests[0].Digest.String() != r2.ImageDigest {
		t.Fatalf("published OCI layout index mismatch: %+v, err=%v", manifest, err)
	}
	replayed, err := idx.Image(manifest.Manifests[0].Digest)
	if err != nil {
		t.Fatal(err)
	}
	layers, err := replayed.Layers()
	if err != nil || len(layers) != 1 {
		t.Fatalf("replayed layers: %v, err=%v", layers, err)
	}
	rc, err := layers[0].Uncompressed()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := io.Copy(io.Discard, rc); err != nil {
		t.Fatalf("replay blobs after cache removal: %v", err)
	}
}

func BenchmarkCatalogKeyCold(b *testing.B) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		syft = filepath.Join(b.TempDir(), "syft-bench")
		if err := os.WriteFile(syft, make([]byte, 80<<20), 0o755); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for range b.N {
		if _, err := catalogKey(context.Background(), "", syft, "filesystem@sha256:bench"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCatalogKeyWarm(b *testing.B) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		syft = filepath.Join(b.TempDir(), "syft-bench")
		if err := os.WriteFile(syft, make([]byte, 80<<20), 0o755); err != nil {
			b.Fatal(err)
		}
	}
	cache := b.TempDir()
	if _, err := catalogKey(context.Background(), cache, syft, "filesystem@sha256:bench"); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if _, err := catalogKey(context.Background(), cache, syft, "filesystem@sha256:bench"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFingerprintAndCatalogSpeculationAndCacheBehavior(t *testing.T) {
	workspace := t.TempDir()
	root := filepath.Join(workspace, "root")
	if err := os.MkdirAll(filepath.Join(root, "app/node_modules/demo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app/node_modules/demo/package.json"), []byte(`{"name":"demo","version":"1.0.0","license":"MIT"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(workspace, "cache")
	callsLog := filepath.Join(workspace, "calls.log")
	fakeSyft := filepath.Join(workspace, "fake-syft")

	writeFake := func(body string) {
		t.Helper()
		if err := os.WriteFile(fakeSyft, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	readCalls := func() int {
		data, err := os.ReadFile(callsLog)
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		if err != nil {
			t.Fatal(err)
		}
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" {
			return 0
		}
		return len(strings.Split(trimmed, "\n"))
	}

	standardFake := "#!/usr/bin/env bash\nset -euo pipefail\n" +
		"echo call >> " + callsLog + "\n" +
		"src=\"\"; out=\"\"\n" +
		"prev=\"\"\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"--source-name\" ]; then src=\"$arg\"; fi\n" +
		"  case \"$arg\" in cyclonedx-json=*) out=\"${arg#cyclonedx-json=}\" ;; esac\n" +
		"  prev=\"$arg\"\n" +
		"done\n" +
		"printf '{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"metadata\":{\"component\":{\"type\":\"file\",\"name\":\"%s\"}},\"components\":[{\"type\":\"library\",\"name\":\"demo\",\"version\":\"1.0.0\",\"purl\":\"pkg:npm/demo@1.0.0\"}]}\\n' \"$src\" > \"$out\"\n"
	writeFake(standardFake)

	// 1. Genuine miss with allowSpeculate=true produces finalized filesystem@<digest>.
	staging1 := filepath.Join(workspace, "staging1")
	if err := os.MkdirAll(staging1, 0o755); err != nil {
		t.Fatal(err)
	}
	sbom1 := filepath.Join(staging1, "sbom.cdx.json")
	var logs1 bytes.Buffer
	digest1, cached1, err := fingerprintAndCatalog(t.Context(), root, cache, fakeSyft, staging1, sbom1, true, &logs1, nil)
	if err != nil || cached1 {
		t.Fatalf("genuine miss failed: cached=%v err=%v", cached1, err)
	}
	if readCalls() != 1 {
		t.Fatalf("expected 1 Syft call on miss, got %d", readCalls())
	}
	raw1, err := os.ReadFile(sbom1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw1), `"name": "filesystem@`+digest1+`"`) {
		t.Fatalf("speculative SBOM did not finalize source name to filesystem@%s:\n%s", digest1, raw1)
	}
	// Staging must have no leftover speculative/config files beside sbom.cdx.json.
	entries, err := os.ReadDir(staging1)
	if err != nil || len(entries) != 1 || entries[0].Name() != "sbom.cdx.json" {
		t.Fatalf("staging leftover entries: %v, err=%v", entries, err)
	}

	// 2. Warm run (allowSpeculate=false) with valid SBOM cache NEVER invokes Syft.
	staging2 := filepath.Join(workspace, "staging2")
	if err := os.MkdirAll(staging2, 0o755); err != nil {
		t.Fatal(err)
	}
	sbom2 := filepath.Join(staging2, "sbom.cdx.json")
	var logs2 bytes.Buffer
	digest2, cached2, err := fingerprintAndCatalog(t.Context(), root, cache, fakeSyft, staging2, sbom2, false, &logs2, nil)
	if err != nil || !cached2 || digest2 != digest1 {
		t.Fatalf("warm cache hit failed: cached=%v digest=%s err=%v", cached2, digest2, err)
	}
	if readCalls() != 1 {
		t.Fatalf("warm hit invoked Syft: calls=%d", readCalls())
	}

	// 3. Snapshot hits (allowSpeculate=false) with corrupt cached SBOM scans once after fingerprinting.
	key, err := catalogKey(t.Context(), cache, fakeSyft, "filesystem@"+digest1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "sboms", key, "sbom.cdx.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	staging3 := filepath.Join(workspace, "staging3")
	if err := os.MkdirAll(staging3, 0o755); err != nil {
		t.Fatal(err)
	}
	sbom3 := filepath.Join(staging3, "sbom.cdx.json")
	var logs3 bytes.Buffer
	_, cached3, err := fingerprintAndCatalog(t.Context(), root, cache, fakeSyft, staging3, sbom3, false, &logs3, nil)
	if err != nil || cached3 {
		t.Fatalf("corrupt cache repair failed: cached=%v err=%v", cached3, err)
	}
	if readCalls() != 2 {
		t.Fatalf("corrupt cache repair calls=%d, want 2", readCalls())
	}

	// 4. Snapshot miss (allowSpeculate=true) producing already-cataloged filesystem
	//    cancels and joins slow speculative Syft and reuses verified cache entry.
	sleepMarker := "7923"
	slowFake := "#!/usr/bin/env bash\nset -euo pipefail\nsleep " + sleepMarker + "\n"
	slowSyft := filepath.Join(workspace, "slow-syft")
	if err := os.WriteFile(slowSyft, []byte(slowFake), 0o755); err != nil {
		t.Fatal(err)
	}
	// Seed cache for slowSyft's key using valid SBOM from run 1.
	slowKey, err := catalogKey(t.Context(), cache, slowSyft, "filesystem@"+digest1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cachedCatalog(t.Context(), filepath.Join(cache, "sboms"), slowKey, filepath.Join(workspace, "seed.json"), func() (coverage.Report, error) {
		return syftCoverage, os.WriteFile(filepath.Join(workspace, "seed.json"), raw1, 0o644)
	}); err != nil {
		t.Fatal(err)
	}
	staging4 := filepath.Join(workspace, "staging4")
	if err := os.MkdirAll(staging4, 0o755); err != nil {
		t.Fatal(err)
	}
	sbom4 := filepath.Join(staging4, "sbom.cdx.json")
	var logs4 bytes.Buffer
	started := time.Now()
	digest4, cached4, err := fingerprintAndCatalog(t.Context(), root, cache, slowSyft, staging4, sbom4, true, &logs4, nil)
	if err != nil || !cached4 || digest4 != digest1 {
		t.Fatalf("speculative cache hit failed: cached=%v digest=%s err=%v", cached4, digest4, err)
	}
	if time.Since(started) > 5*time.Second {
		t.Fatalf("speculative cache hit did not cancel slow Syft promptly: %v", time.Since(started))
	}
	if leftovers := findCmdlineProcesses(t, "sleep", sleepMarker); len(leftovers) != 0 {
		t.Fatalf("cancelled speculative Syft left processes: %v", leftovers)
	}

	// 5. Cancellation during genuine miss stops and joins both operations and leaves no cache entry.
	cancelCache := filepath.Join(workspace, "cancel-cache")
	staging5 := filepath.Join(workspace, "staging5")
	if err := os.MkdirAll(staging5, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	var logs5 bytes.Buffer
	_, _, err = fingerprintAndCatalog(ctx, root, cancelCache, slowSyft, staging5, filepath.Join(staging5, "sbom.cdx.json"), true, &logs5, nil)
	if err == nil {
		t.Fatal("cancelled speculative catalog unexpectedly succeeded")
	}
	if leftovers := findCmdlineProcesses(t, "sleep", sleepMarker); len(leftovers) != 0 {
		t.Fatalf("cancelled speculative catalog left processes: %v", leftovers)
	}
	sbomEntries, _ := filepath.Glob(filepath.Join(cancelCache, "sboms", "*", "sbom.cdx.json"))
	if len(sbomEntries) != 0 {
		t.Fatalf("cancelled speculative catalog published cache entries: %v", sbomEntries)
	}
}

func TestSpeculativeCatalogParityWithRealSyft(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to verify speculative vs serial CycloneDX parity with real Syft")
	}
	syft, err := exec.LookPath(syft)
	if err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	root := filepath.Join(workspace, "root")
	if err := os.MkdirAll(filepath.Join(root, "app/node_modules/alpha"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "usr/share/sbom"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app/node_modules/alpha/package.json"), []byte(`{"name":"alpha","version":"1.2.3","license":"Apache-2.0"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app/node_modules/alpha/LICENSE"), []byte("Apache License, Version 2.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundleDoc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"bundled-lib","version":"4.5.6","purl":"pkg:npm/bundled-lib@4.5.6","evidence":{"occurrences":[{"location":"/app/dist/bundle.js"}]},"properties":[{"name":"bomscan:bundle","value":"true"}]}]}`
	if err := os.WriteFile(filepath.Join(root, "usr/share/sbom/bomscan-bundled.cdx.json"), []byte(bundleDoc), 0o644); err != nil {
		t.Fatal(err)
	}

	runMode := func(name string, speculate bool) (string, []byte) {
		t.Helper()
		cache := filepath.Join(workspace, "cache-"+name)
		staging := filepath.Join(workspace, "staging-"+name)
		if err := os.MkdirAll(staging, 0o755); err != nil {
			t.Fatal(err)
		}
		sbom := filepath.Join(staging, "sbom.cdx.json")
		var logs bytes.Buffer
		digest, cached, err := fingerprintAndCatalog(t.Context(), root, cache, syft, staging, sbom, speculate, &logs, nil)
		if err != nil || cached {
			t.Fatalf("%s failed: cached=%v err=%v\n%s", name, cached, err, logs.String())
		}
		data, err := os.ReadFile(sbom)
		if err != nil {
			t.Fatal(err)
		}
		return digest, data
	}

	serialDigest, serialBytes := runMode("serial", false)
	specDigest, specBytes := runMode("spec", true)
	if serialDigest != specDigest {
		t.Fatalf("digest mismatch: serial=%s spec=%s", serialDigest, specDigest)
	}
	assertCycloneDXParity(t, serialBytes, specBytes, "filesystem@"+serialDigest)
	if !strings.Contains(string(specBytes), "/app/dist/bundle.js") || !strings.Contains(string(specBytes), "bomscan:bundle") {
		t.Fatalf("bundle.Merge properties/locations missing from speculative SBOM:\n%s", specBytes)
	}
}

func assertCycloneDXParity(t *testing.T, wantRaw, gotRaw []byte, wantSource string) {
	t.Helper()
	type property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type component struct {
		Type       string     `json:"type"`
		Name       string     `json:"name"`
		Version    string     `json:"version"`
		PURL       string     `json:"purl"`
		CPE        string     `json:"cpe"`
		Licenses   any        `json:"licenses"`
		Properties []property `json:"properties"`
	}
	type dep struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
	type doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"component"`
		} `json:"metadata"`
		Components   []component `json:"components"`
		Dependencies []dep       `json:"dependencies"`
	}
	parse := func(raw []byte) doc {
		var d doc
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("parse CycloneDX: %v", err)
		}
		slices.SortFunc(d.Components, func(a, b component) int {
			if c := strings.Compare(a.PURL, b.PURL); c != 0 {
				return c
			}
			return strings.Compare(a.Name, b.Name)
		})
		for i := range d.Components {
			slices.SortFunc(d.Components[i].Properties, func(a, b property) int {
				if c := strings.Compare(a.Name, b.Name); c != 0 {
					return c
				}
				return strings.Compare(a.Value, b.Value)
			})
		}
		slices.SortFunc(d.Dependencies, func(a, b dep) int { return strings.Compare(a.Ref, b.Ref) })
		for i := range d.Dependencies {
			slices.Sort(d.Dependencies[i].DependsOn)
		}
		return d
	}
	want := parse(wantRaw)
	got := parse(gotRaw)
	if got.Metadata.Component.Name != wantSource {
		t.Fatalf("source name = %q, want %q", got.Metadata.Component.Name, wantSource)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("CycloneDX parity mismatch:\nwant: %+v\ngot:  %+v", want, got)
	}
}
