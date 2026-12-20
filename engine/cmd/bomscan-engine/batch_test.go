package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Visorian/bomscan/engine/internal/build"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestBatchManifestValidation(t *testing.T) {
	workspace := t.TempDir()
	fakeSyft := filepath.Join(workspace, "syft")
	if err := os.WriteFile(fakeSyft, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(workspace, "existing")
	if err := os.Mkdir(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		manifest string
		wantErr  string
	}{
		{"wrong schema", `{"schemaVersion":"other/v1","targets":[]}`, "unsupported batch manifest schema"},
		{"empty targets", `{"schemaVersion":"bomscan.batch/v1","targets":[]}`, "at least one target"},
		{"duplicate outputs", fmt.Sprintf(`{"schemaVersion":"bomscan.batch/v1","targets":[{"context":%q,"output":%q},{"context":%q,"output":%q}]}`, workspace, filepath.Join(workspace, "dup"), workspace, filepath.Join(workspace, "dup")), "duplicate batch output"},
		{"existing output", fmt.Sprintf(`{"schemaVersion":"bomscan.batch/v1","targets":[{"context":%q,"output":%q}]}`, workspace, existing), "output already exists"},
		{"non-linux platform", fmt.Sprintf(`{"schemaVersion":"bomscan.batch/v1","targets":[{"context":%q,"output":%q,"platform":"darwin/amd64"}]}`, workspace, filepath.Join(workspace, "out")), "only Linux"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(workspace, tc.name+".json")
			if err := os.WriteFile(path, []byte(tc.manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			err := run(t.Context(), []string{"build-batch", "--manifest", path, "--syft", fakeSyft}, nil, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestSyftBatchPreparesTargetsConcurrently(t *testing.T) {
	// Hold each base lookup open until both workers arrive, then cancel before
	// either can fetch layers or start Syft. The third target must stay queued.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	lookups := make(map[string]bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, tag, ok := strings.Cut(r.URL.Path, "/manifests/")
		if !ok {
			return
		}
		mu.Lock()
		lookups[tag] = true
		if len(lookups) == 2 {
			cancel()
		}
		mu.Unlock()
		<-ctx.Done()
	}))
	defer srv.Close()

	dir := t.TempDir()
	manifest := batchManifest{SchemaVersion: batchManifestSchema, TargetConcurrency: 2}
	for _, id := range []string{"first", "second", "queued"} {
		file := "Dockerfile." + id
		body := "FROM " + strings.TrimPrefix(srv.URL, "http://") + "/test/base:" + id + "\n"
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		manifest.Targets = append(manifest.Targets, batchTarget{
			ID: id, Context: dir, Dockerfile: file, Output: filepath.Join(dir, id),
		})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "batch.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err = run(ctx, []string{"build-batch", "--manifest", path, "--cache", t.TempDir(), "--cataloger", "syft", "--syft", "true"}, &build.BaseSelections{}, &stdout, &stderr)
	mu.Lock()
	defer mu.Unlock()
	if !errors.Is(err, context.Canceled) || !maps.Equal(lookups, map[string]bool{"first": true, "second": true}) {
		t.Fatalf("concurrent base lookups = %v, err = %v\n%s\n%s", lookups, err, stdout.String(), stderr.String())
	}
	for _, target := range manifest.Targets {
		assertNoPublishedOutput(t, dir, target.Output)
	}
}

func TestBatchModeParityReusePipeliningAndCancellation(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native batch CLI builds with the real Syft cataloger")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("native image builds require Linux")
	}
	syft, err := exec.LookPath(syft)
	if err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	binary := filepath.Join(workspace, "bomscan")
	compile := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	compile.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile real CLI: %v\n%s", err, output)
	}
	base := os.Getenv("BOMSCAN_E2E_BASE")
	if base == "" {
		base = "alpine:3.22"
	}

	// Build deterministic multi-Dockerfile repository fixture:
	// - Dockerfile.a & Dockerfile.b share root context + default .dockerignore + identical COPY shared/
	// - Dockerfile.custom has Dockerfile.custom.dockerignore excluding shared/secret-pkg
	// - web/Dockerfile uses web/ as its own build context
	repoDir := filepath.Join(workspace, "repo")
	files := map[string]string{
		".dockerignore": "ignored.txt\n",
		"ignored.txt":   "never copied\n",
		"shared/node_modules/common-lib/package.json": `{"name":"common-lib","version":"1.0.0","license":"MIT"}` + "\n",
		"shared/node_modules/common-lib/payload.bin":  strings.Repeat("shared-bytes-", 4096),
		"shared/node_modules/secret-pkg/package.json": `{"name":"secret-pkg","version":"9.9.9","license":"MIT"}` + "\n",
		"a/node_modules/svc-a/package.json":           `{"name":"svc-a","version":"1.1.0","license":"MIT"}` + "\n",
		"b/node_modules/svc-b/package.json":           `{"name":"svc-b","version":"1.2.0","license":"MIT"}` + "\n",
		"web/node_modules/web-pkg/package.json":       `{"name":"web-pkg","version":"2.0.0","license":"MIT"}` + "\n",
		"Dockerfile.a":                                "FROM scratch\nCOPY shared /app/shared\nCOPY a /app/a\n",
		"Dockerfile.b":                                "FROM scratch\nCOPY shared /app/shared\nCOPY b /app/b\n",
		"Dockerfile.custom":                           "FROM scratch\nCOPY shared /app/shared\n",
		"Dockerfile.custom.dockerignore":              "shared/node_modules/secret-pkg\n",
		"web/Dockerfile":                              "FROM scratch\nCOPY node_modules /app/node_modules\n",
	}
	for rel, body := range files {
		full := filepath.Join(repoDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Let timestamps settle past racyStatWindow so private-context reuse avoids re-hashing.
	time.Sleep(30 * time.Millisecond)

	type spec struct {
		id         string
		contextDir string
		dockerfile string
	}
	specs := []spec{
		{"Dockerfile.a", repoDir, "Dockerfile.a"},
		{"Dockerfile.b", repoDir, "Dockerfile.b"},
		{"Dockerfile.custom", repoDir, "Dockerfile.custom"},
		{"web/Dockerfile", filepath.Join(repoDir, "web"), "Dockerfile"},
	}

	// 1. Run serial builds first.
	serialReceipts := make([]receipt, len(specs))
	serialSBOMs := make([][]byte, len(specs))
	for i, s := range specs {
		out := filepath.Join(workspace, fmt.Sprintf("serial-%d", i))
		cmd := exec.CommandContext(t.Context(), binary,
			"build", "--file", s.dockerfile, "--syft", syft, "--output", out, s.contextDir,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("serial build %s: %v\n%s", s.id, err, stderr.String())
		}
		if err := json.Unmarshal(stdout.Bytes(), &serialReceipts[i]); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(out, serialReceipts[i].SBOM.File))
		if err != nil {
			t.Fatal(err)
		}
		serialSBOMs[i] = data
	}

	// 2. Run all 4 in one build-batch with privateContexts enabled.
	manifestTargets := make([]batchTarget, len(specs))
	for i, s := range specs {
		manifestTargets[i] = batchTarget{
			ID:         s.id,
			Context:    s.contextDir,
			Dockerfile: s.dockerfile,
			Output:     filepath.Join(workspace, fmt.Sprintf("batch-%d", i)),
		}
	}
	manifest := batchManifest{
		SchemaVersion:   batchManifestSchema,
		PrivateContexts: []string{repoDir, filepath.Join(repoDir, "web")},
		Targets:         manifestTargets,
	}
	manifestPath := filepath.Join(workspace, "manifest.json")
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, rawManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	batchCmd := exec.CommandContext(t.Context(), binary, "build-batch", "--manifest", manifestPath, "--syft", syft)
	var batchOut, batchErr bytes.Buffer
	batchCmd.Stdout, batchCmd.Stderr = &batchOut, &batchErr
	if err := batchCmd.Run(); err != nil {
		t.Fatalf("batch build failed: %v\n%s", err, batchErr.String())
	}

	// Verify COPY selection digest reuse occurred (Dockerfile.b reused Dockerfile.a's shared/).
	if !strings.Contains(batchErr.String(), "selectionReuses=1") {
		t.Fatalf("expected selectionReuses=1 in batch logs:\n%s", batchErr.String())
	}

	// Compare every target's filesystem digest and CycloneDX SBOM against serial execution.
	for i, s := range specs {
		out := manifestTargets[i].Output
		rawReceipt, err := os.ReadFile(filepath.Join(out, "receipt.json"))
		if err != nil {
			t.Fatalf("read batch receipt %s: %v", s.id, err)
		}
		var rec receipt
		if err := json.Unmarshal(rawReceipt, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.FilesystemDigest != serialReceipts[i].FilesystemDigest {
			t.Fatalf("%s digest mismatch: batch=%s serial=%s", s.id, rec.FilesystemDigest, serialReceipts[i].FilesystemDigest)
		}
		sbomBytes, err := os.ReadFile(filepath.Join(out, rec.SBOM.File))
		if err != nil {
			t.Fatal(err)
		}
		assertCycloneDXParity(t, serialSBOMs[i], sbomBytes, "filesystem@"+rec.FilesystemDigest)
		if s.id == "Dockerfile.a" && !strings.Contains(string(sbomBytes), "pkg:npm/secret-pkg@9.9.9") {
			t.Fatalf("Dockerfile.a unexpectedly omitted secret-pkg")
		}
		if s.id == "Dockerfile.custom" && strings.Contains(string(sbomBytes), "secret-pkg") {
			t.Fatalf("Dockerfile.custom leaked secret-pkg despite Dockerfile.custom.dockerignore")
		}
		if s.id == "web/Dockerfile" && (strings.Contains(string(sbomBytes), "common-lib") || !strings.Contains(string(sbomBytes), "pkg:npm/web-pkg@2.0.0")) {
			t.Fatalf("web/Dockerfile did not observe only its own context:\n%s", sbomBytes)
		}
	}

	t.Run("mutable base tags deduplicate within a batch and resolve freshly across batches", func(t *testing.T) {
		regHandler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
		var tagHeads, tagGets, pinnedRequests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v2/test/mutable/manifests/latest" {
				switch r.Method {
				case http.MethodHead:
					tagHeads.Add(1)
				case http.MethodGet:
					tagGets.Add(1)
				}
			}
			if strings.HasPrefix(r.URL.Path, "/v2/test/pinned/manifests/") {
				pinnedRequests.Add(1)
			}
			regHandler.ServeHTTP(w, r)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		img1 := makeRegistryTestImage(t, "mutable-v1")
		img2 := makeRegistryTestImage(t, "mutable-v2")
		d1, err := img1.Digest()
		if err != nil {
			t.Fatal(err)
		}
		d2, err := img2.Digest()
		if err != nil {
			t.Fatal(err)
		}
		tag, err := name.NewTag(host + "/test/mutable:latest")
		if err != nil {
			t.Fatal(err)
		}
		// The tag names an index, but receipts and base keys use its child digest.
		index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
			Add: img1, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: runtime.GOARCH}},
		})
		if err := remote.WriteIndex(tag, index); err != nil {
			t.Fatal(err)
		}
		refPin, _ := name.ParseReference(host + "/test/pinned@" + d1.String())
		if err := remote.Write(refPin, img1); err != nil {
			t.Fatal(err)
		}

		ctxDir := filepath.Join(workspace, "tag-ctx")
		if err := os.MkdirAll(ctxDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mutRef := tag.Name()
		mutRefImplicit := host + "/test/mutable"
		pinRef := host + "/test/pinned@" + d1.String()
		// Dockerfile.mut1 references the same mutable tag via two reachable stages with different spellings,
		// verifying stage-local deduplication preserves both original keys in receipt.Build.Bases.
		_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile.mut1"), []byte(
			"FROM "+mutRef+" AS s1\n"+
				"WORKDIR /s1\n"+
				"FROM "+mutRefImplicit+" AS s2\n"+
				"COPY --from=s1 /app/file.txt /from-s1.txt\n",
		), 0o644)
		_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile.mut2"), []byte("FROM "+mutRefImplicit+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile.pin1"), []byte("FROM "+pinRef+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile.pin2"), []byte("FROM "+pinRef+"\n"), 0o644)

		readBases := func(out string) map[string]string {
			data, err := os.ReadFile(filepath.Join(out, "receipt.json"))
			if err != nil {
				t.Fatal(err)
			}
			var r receipt
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			return r.Build.Bases
		}

		cache := filepath.Join(workspace, "tag-cache")
		runBatch := func(label string, digest v1.Hash, wantHeads, wantGets int32) {
			t.Helper()
			m := batchManifest{SchemaVersion: batchManifestSchema}
			for _, id := range []string{"mut1", "mut2", "pin1", "pin2"} {
				m.Targets = append(m.Targets, batchTarget{
					ID: id, Context: ctxDir, Dockerfile: "Dockerfile." + id, Output: filepath.Join(workspace, label, id),
				})
			}
			path := filepath.Join(workspace, "tag-manifest.json")
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			tagHeads.Store(0)
			tagGets.Store(0)
			pinnedRequests.Store(0)
			cmd := exec.CommandContext(t.Context(), binary, "build-batch", "--cache", cache, "--manifest", path, "--syft", syft)
			if logs, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s batch failed: %v\n%s", label, err, logs)
			}
			want := map[string]string{mutRef: digest.String(), mutRefImplicit: digest.String()}
			if got := readBases(m.Targets[0].Output); !maps.Equal(got, want) {
				t.Fatalf("%s mut1 bases = %v, want %v", label, got, want)
			}
			delete(want, mutRef)
			if got := readBases(m.Targets[1].Output); !maps.Equal(got, want) {
				t.Fatalf("%s mut2 bases = %v, want %v", label, got, want)
			}
			if heads, gets := tagHeads.Load(), tagGets.Load(); heads != wantHeads || gets != wantGets {
				t.Errorf("%s tag requests = %d HEAD, %d GET, want %d HEAD, %d GET", label, heads, gets, wantHeads, wantGets)
			}
			if n := pinnedRequests.Load(); n > 1 || (label != "cold" && n != 0) {
				t.Fatalf("%s batch made %d pinned manifest requests", label, n)
			}
		}

		runBatch("cold", d1, 0, 1)
		runBatch("warm", d1, 1, 0)

		// A changed step needs a worker, but preflight already checked the tag
		// and selected its platform image for this invocation.
		changeStep := func(dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile.mut2"), []byte("FROM "+mutRefImplicit+"\nWORKDIR /"+dir+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		changeStep("batch")
		runBatch("changed-step", d1, 1, 0)
		t.Run("single build with a changed step", func(t *testing.T) {
			changeStep("single")
			tagHeads.Store(0)
			tagGets.Store(0)
			out := filepath.Join(workspace, "single")
			cmd := exec.CommandContext(t.Context(), binary, "build", "--cache", cache, "--output", out, "--file", "Dockerfile.mut2", "--syft", syft, ctxDir)
			if logs, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("single build failed: %v\n%s", err, logs)
			}
			if got := readBases(out); !maps.Equal(got, map[string]string{mutRefImplicit: d1.String()}) {
				t.Fatalf("single build bases = %v", got)
			}
			if heads, gets := tagHeads.Load(), tagGets.Load(); heads != 1 || gets != 0 {
				t.Fatalf("single build tag requests = %d HEAD, %d GET, want 1 HEAD, 0 GET", heads, gets)
			}
		})
		if err := remote.Write(tag, img2); err != nil {
			t.Fatal(err)
		}
		// The new manifest is not cached, so the worker must fetch it.
		runBatch("moved", d2, 1, 1)
		runBatch("warm-moved", d2, 1, 0)
	})

	t.Run("cancellation stops both in-flight RUN and in-flight catalog cleanly", func(t *testing.T) {
		subDir := t.TempDir()
		catSleep := "7925"
		runSleep := "7926"
		catReadyFile := filepath.Join(subDir, "catalog-ready")
		slowSyft := filepath.Join(subDir, "slow-cat-syft")
		// Signal readiness through a marker file because speculative Syft buffers stderr
		// until it finishes (preventing noise on cache hits).
		script := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\ntouch %q\nexec sleep %s\n", catReadyFile, catSleep)
		if err := os.WriteFile(slowSyft, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cancelCtxDir := filepath.Join(subDir, "cancel-ctx")
		if err := os.MkdirAll(cancelCtxDir, 0o755); err != nil {
			t.Fatal(err)
		}
		nonce := fmt.Sprintf("%s-%d", filepath.Base(filepath.Dir(subDir)), time.Now().UnixNano())
		_ = os.WriteFile(filepath.Join(cancelCtxDir, "nonce.txt"), []byte(nonce), 0o644)
		// Target 0 finishes building fast (scratch + unique nonce so SBOM cache misses) and enters slowSyft.
		_ = os.WriteFile(filepath.Join(cancelCtxDir, "Dockerfile.cat"), []byte("FROM scratch\nCOPY nonce.txt /nonce.txt\n"), 0o644)
		// Target 1 starts building while Target 0 is cataloging, entering a hanging RUN.
		_ = os.WriteFile(filepath.Join(cancelCtxDir, "Dockerfile.run"), []byte(fmt.Sprintf("FROM %s\nRUN printf 'bomscan-batch-run-ready\\n'; sleep %s\n", base, runSleep)), 0o644)

		out0 := filepath.Join(subDir, "cancel-0")
		out1 := filepath.Join(subDir, "cancel-1")
		m := batchManifest{
			SchemaVersion: batchManifestSchema,
			Targets: []batchTarget{
				{ID: "Dockerfile.cat", Context: cancelCtxDir, Dockerfile: "Dockerfile.cat", Output: out0},
				{ID: "Dockerfile.run", Context: cancelCtxDir, Dockerfile: "Dockerfile.run", Output: out1},
			},
		}
		mPath := filepath.Join(subDir, "cancel-manifest.json")
		rawM, _ := json.Marshal(m)
		_ = os.WriteFile(mPath, rawM, 0o600)

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "build-batch", "--manifest", mPath, "--cataloger", "syft", "--syft", slowSyft)
		stderrPipe, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		runReady := make(chan struct{})
		readDone := make(chan error, 1)
		var logs bytes.Buffer
		go func() {
			scanner := bufio.NewScanner(stderrPipe)
			for scanner.Scan() {
				line := scanner.Text()
				fmt.Fprintln(&logs, line)
				if line == "bomscan-batch-run-ready" {
					select {
					case <-runReady:
					default:
						close(runReady)
					}
				}
			}
			readDone <- scanner.Err()
		}()
		waitDone := make(chan error, 1)
		go func() { waitDone <- cmd.Wait() }()

		bothReady := make(chan struct{})
		go func() {
			select {
			case <-runReady:
			case <-ctx.Done():
				return
			}
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				if _, err := os.Stat(catReadyFile); err == nil {
					close(bothReady)
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()

		select {
		case <-bothReady:
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
		case err := <-waitDone:
			<-readDone
			t.Fatalf("batch exited before both catalog and RUN were in flight: %v\n%s", err, logs.String())
		case <-ctx.Done():
			<-waitDone
			<-readDone
			t.Fatalf("timed out waiting for simultaneous catalog and RUN:\n%s", logs.String())
		}
		if err := <-waitDone; err == nil {
			t.Fatal("interrupted batch unexpectedly succeeded")
		}
		if err := <-readDone; err != nil && !errors.Is(err, os.ErrClosed) {
			t.Fatal(err)
		}
		if leftovers := findCmdlineProcesses(t, "sleep", catSleep); len(leftovers) != 0 {
			t.Fatalf("catalog process survived batch cancellation: %v", leftovers)
		}
		if leftovers := findCmdlineProcesses(t, "sleep", runSleep); len(leftovers) != 0 {
			t.Fatalf("RUN process survived batch cancellation: %v", leftovers)
		}
		assertNoPublishedOutput(t, subDir, out0)
		assertNoPublishedOutput(t, subDir, out1)
	})

	t.Run("per-target timeout attributes the slow target and stops batch work", func(t *testing.T) {
		subDir := t.TempDir()
		timeoutSleep := "7927"
		timeoutCtxDir := filepath.Join(subDir, "timeout-ctx")
		if err := os.MkdirAll(timeoutCtxDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(timeoutCtxDir, "Dockerfile.fast"), []byte("FROM scratch\n"), 0o644)
		_ = os.WriteFile(filepath.Join(timeoutCtxDir, "Dockerfile.slow"), []byte(fmt.Sprintf("FROM %s\nRUN sleep %s\n", base, timeoutSleep)), 0o644)
		outFast := filepath.Join(subDir, "to-fast")
		outSlow := filepath.Join(subDir, "to-slow")
		m := batchManifest{
			SchemaVersion: batchManifestSchema,
			Targets: []batchTarget{
				{ID: "Dockerfile.fast", Context: timeoutCtxDir, Dockerfile: "Dockerfile.fast", Output: outFast, TimeoutMs: 60000},
				{ID: "Dockerfile.slow", Context: timeoutCtxDir, Dockerfile: "Dockerfile.slow", Output: outSlow, TimeoutMs: 1500},
			},
		}
		mPath := filepath.Join(subDir, "timeout-manifest.json")
		rawM, _ := json.Marshal(m)
		_ = os.WriteFile(mPath, rawM, 0o600)

		cmd := exec.CommandContext(t.Context(), binary, "build-batch", "--manifest", mPath, "--syft", syft)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err == nil {
			t.Fatal("timed-out batch unexpectedly succeeded")
		}
		var sawTimeout bool
		for line := range strings.SplitSeq(strings.TrimSpace(stdout.String()), "\n") {
			if line == "" {
				continue
			}
			var ev batchEvent
			if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == "error" && ev.ID == "Dockerfile.slow" && ev.TimedOut {
				sawTimeout = true
			}
		}
		if !sawTimeout {
			t.Fatalf("missing timedOut error event for Dockerfile.slow:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
		}
		if leftovers := findCmdlineProcesses(t, "sleep", timeoutSleep); len(leftovers) != 0 {
			t.Fatalf("timed-out target left RUN process behind: %v", leftovers)
		}
		assertNoPublishedOutput(t, subDir, outSlow)
	})

	t.Run("target deadline expires during catalog handoff and attributes waiting target", func(t *testing.T) {
		subDir := t.TempDir()
		blockSleep := "7928"
		slowSyft := filepath.Join(subDir, "slow-handoff-syft")
		script := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nexec sleep %s\n", blockSleep)
		if err := os.WriteFile(slowSyft, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		ctxDir := filepath.Join(subDir, "handoff-ctx")
		if err := os.MkdirAll(ctxDir, 0o755); err != nil {
			t.Fatal(err)
		}
		nonce := fmt.Sprintf("%s-%d", filepath.Base(filepath.Dir(subDir)), time.Now().UnixNano())
		_ = os.WriteFile(filepath.Join(ctxDir, "nonce.txt"), []byte(nonce), 0o644)
		_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile.blocker"), []byte("FROM scratch\nCOPY nonce.txt /nonce.txt\n"), 0o644)
		_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile.waiter"), []byte("FROM scratch\n"), 0o644)
		outBlocker := filepath.Join(subDir, "ho-blocker")
		outWaiter := filepath.Join(subDir, "ho-waiter")
		m := batchManifest{
			SchemaVersion: batchManifestSchema,
			Targets: []batchTarget{
				{ID: "Dockerfile.blocker", Context: ctxDir, Dockerfile: "Dockerfile.blocker", Output: outBlocker, TimeoutMs: 60000},
				{ID: "Dockerfile.waiter", Context: ctxDir, Dockerfile: "Dockerfile.waiter", Output: outWaiter, TimeoutMs: 500},
			},
		}
		mPath := filepath.Join(subDir, "handoff-manifest.json")
		rawM, _ := json.Marshal(m)
		_ = os.WriteFile(mPath, rawM, 0o600)

		started := time.Now()
		// Prepare the blocker first so the waiter can only time out during handoff.
		cmd := exec.CommandContext(t.Context(), binary, "build-batch", "--manifest", mPath, "--cataloger", "syft", "--syft", slowSyft, "--target-concurrency", "1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err == nil {
			t.Fatal("handoff timeout batch unexpectedly succeeded")
		}
		if elapsed := time.Since(started); elapsed > 10*time.Second {
			t.Fatalf("handoff timeout took %v; waiter deadline did not fire during handoff", elapsed)
		}
		var sawWaiterTimeout bool
		for line := range strings.SplitSeq(strings.TrimSpace(stdout.String()), "\n") {
			if line == "" {
				continue
			}
			var ev batchEvent
			if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == "error" && ev.ID == "Dockerfile.waiter" && ev.TimedOut {
				sawWaiterTimeout = true
			}
		}
		if !sawWaiterTimeout {
			t.Fatalf("missing timedOut error event for Dockerfile.waiter:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
		}
		if leftovers := findCmdlineProcesses(t, "sleep", blockSleep); len(leftovers) != 0 {
			t.Fatalf("blocked catalog process survived handoff timeout: %v", leftovers)
		}
		assertNoPublishedOutput(t, subDir, outBlocker)
		assertNoPublishedOutput(t, subDir, outWaiter)
	})
}
