package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWarmSnapshotStackDigestReuseAndVerify(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native warm digest reuse tests with real Syft")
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

	runBuild := func(t *testing.T, cacheDir, ctxDir, outDir, syftBin string, extraArgs ...string) (receipt, []byte, string, error) {
		t.Helper()
		args := []string{"build", "--cache", cacheDir, "--output", outDir, "--syft", syftBin}
		args = append(args, extraArgs...)
		args = append(args, ctxDir)
		cmd := exec.CommandContext(t.Context(), binary, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err != nil {
			return receipt{}, nil, stderr.String(), err
		}
		rawReceipt, readErr := os.ReadFile(filepath.Join(outDir, "receipt.json"))
		if readErr != nil {
			t.Fatalf("read receipt: %v", readErr)
		}
		var r receipt
		if unmarshalErr := json.Unmarshal(rawReceipt, &r); unmarshalErr != nil {
			t.Fatalf("parse receipt: %v", unmarshalErr)
		}
		sbomBytes, readErr := os.ReadFile(filepath.Join(outDir, "sbom.cdx.json"))
		if readErr != nil {
			t.Fatalf("read sbom: %v", readErr)
		}
		return r, sbomBytes, stderr.String(), nil
	}

	// Build a deterministic 2-stage fixture so both reachable non-final stage
	// provenance and final bundle/fingerprint steps are exercised.
	cacheDir := filepath.Join(workspace, "cache")
	ctxDir := filepath.Join(workspace, "ctx")
	if err := os.MkdirAll(filepath.Join(ctxDir, "app", "node_modules", "warm-pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ctxDir, "app", "node_modules", "warm-pkg", "package.json"), []byte(`{"name":"warm-pkg","version":"1.0.0","license":"MIT"}`+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctxDir, "data.txt"), []byte("v1\n"), 0o644)
	js := "// ../node_modules/.bun/nested@1.2.3/node_modules/nested/index.js\nvar kept = true;\n"
	if err := os.WriteFile(filepath.Join(ctxDir, "app", "main.js"), []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}
	df := fmt.Sprintf(`FROM %s AS prep
COPY data.txt /prep/data.txt

FROM %s AS final
COPY --from=prep /prep /app
COPY app /app
`, base, base)
	_ = os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte(df), 0o644)

	// 1. Cold build populates snapshots, digest record, and SBOM catalog.
	coldOut := filepath.Join(workspace, "out-cold")
	coldR, coldSBOM, coldStderr, err := runBuild(t, cacheDir, ctxDir, coldOut, syft)
	if err != nil {
		t.Fatalf("cold build failed: %v\n%s", err, coldStderr)
	}
	if coldR.SBOM.Cached {
		t.Fatalf("cold build unexpectedly reported cached SBOM")
	}
	if !bytes.Contains(coldSBOM, []byte("pkg:npm/nested@1.2.3")) {
		t.Fatal("cold SBOM omitted bundled JavaScript evidence")
	}
	if coldR.Build == nil || coldR.Build.PhaseSeconds["fingerprint"] <= 0 {
		t.Fatalf("cold build missing fingerprint phase timing: %+v", coldR.Build)
	}

	// 2. Warm rebuild reuses recorded stack digest, skips evidence & fingerprinting,
	//    verifies catalog checksum, and returns identical digest and SBOM bytes.
	t.Run("warm rebuild skips evidence and fingerprinting", func(t *testing.T) {
		warmOut := filepath.Join(workspace, "out-warm")
		warmR, warmSBOM, warmStderr, err := runBuild(t, cacheDir, ctxDir, warmOut, syft)
		if err != nil {
			t.Fatalf("warm build failed: %v\n%s", err, warmStderr)
		}
		if warmR.FilesystemDigest != coldR.FilesystemDigest {
			t.Fatalf("warm digest = %s, want %s", warmR.FilesystemDigest, coldR.FilesystemDigest)
		}
		if !bytes.Equal(warmSBOM, coldSBOM) {
			t.Fatalf("warm SBOM bytes differ from cold build")
		}
		if !warmR.SBOM.Cached {
			t.Fatalf("warm build did not report sbom.cached=true")
		}
		if warmR.Build == nil || warmR.Build.SnapshotSHA256 != coldR.Build.SnapshotSHA256 || len(warmR.Build.Stages) != 2 {
			t.Fatalf("warm build receipt metadata mismatch: %+v", warmR.Build)
		}
		for _, skipped := range []string{"provenance", "bundle", "fingerprint"} {
			if _, present := warmR.Build.PhaseSeconds[skipped]; present {
				t.Fatalf("warm build should have skipped %s phase, got phases %+v\nstderr:\n%s", skipped, warmR.Build.PhaseSeconds, warmStderr)
			}
		}
	})

	t.Run("auto cache separates builds without Syft", func(t *testing.T) {
		// The same stack can include a helper that only the no-Syft
		// build catalogs natively. Neither lookup may bypass that choice.
		for _, label := range []string{"first", "repeat"} {
			r, _, logs, err := runBuild(t, cacheDir, ctxDir, filepath.Join(workspace, "without-syft-"+label), "")
			if err != nil || r.SBOM.Cached != (label == "repeat") {
				t.Fatalf("%s without Syft: cached=%v err=%v\n%s", label, r.SBOM.Cached, err, logs)
			}
		}
	})

	// 3. --verify always recomputes evidence and fingerprint before catalog lookup.
	t.Run("verify flag forces evidence and fingerprint recomputation", func(t *testing.T) {
		verOut := filepath.Join(workspace, "out-verify")
		verR, verSBOM, verStderr, err := runBuild(t, cacheDir, ctxDir, verOut, syft, "--verify")
		if err != nil {
			t.Fatalf("--verify build failed: %v\n%s", err, verStderr)
		}
		if verR.FilesystemDigest != coldR.FilesystemDigest {
			t.Fatalf("--verify digest = %s, want %s", verR.FilesystemDigest, coldR.FilesystemDigest)
		}
		if !bytes.Equal(verSBOM, coldSBOM) {
			t.Fatalf("--verify SBOM bytes differ from cold build")
		}
		if !verR.SBOM.Cached {
			t.Fatalf("--verify should still reuse verified catalog after fingerprinting")
		}
		for _, required := range []string{"provenance", "bundle", "fingerprint"} {
			if _, present := verR.Build.PhaseSeconds[required]; !present {
				t.Fatalf("--verify build missing %s phase, got %+v", required, verR.Build.PhaseSeconds)
			}
		}
	})

	// 4. Recovery from missing and corrupt digest records.
	t.Run("recovers from missing and corrupt digest records", func(t *testing.T) {
		digestsDir := filepath.Join(cacheDir, "digests")
		entries, err := os.ReadDir(digestsDir)
		if err != nil || len(entries) == 0 {
			t.Fatalf("expected recorded stack digest in %s, err=%v entries=%v", digestsDir, err, entries)
		}
		for _, e := range entries {
			if err := os.WriteFile(filepath.Join(digestsDir, e.Name()), []byte("{corrupt"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		recOut := filepath.Join(workspace, "out-corrupt-digest")
		recR, recSBOM, recStderr, err := runBuild(t, cacheDir, ctxDir, recOut, syft)
		if err != nil {
			t.Fatalf("corrupt-digest recovery build failed: %v\n%s", err, recStderr)
		}
		if recR.FilesystemDigest != coldR.FilesystemDigest || !bytes.Equal(recSBOM, coldSBOM) {
			t.Fatalf("corrupt-digest recovery mismatched digest or SBOM")
		}
		if _, present := recR.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("corrupt digest record should have forced fingerprint recomputation")
		}
		// Deleting all digest records also recovers and repopulates for the following warm build.
		if err := os.RemoveAll(digestsDir); err != nil {
			t.Fatal(err)
		}
		missRecOut := filepath.Join(workspace, "out-missing-digest")
		missRecR, _, missRecStderr, err := runBuild(t, cacheDir, ctxDir, missRecOut, syft)
		if err != nil {
			t.Fatalf("missing-digest recovery build failed: %v\n%s", err, missRecStderr)
		}
		if _, present := missRecR.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("missing digest record should have forced fingerprint recomputation")
		}
		afterRecOut := filepath.Join(workspace, "out-after-recovery")
		afterRecR, _, afterRecStderr, err := runBuild(t, cacheDir, ctxDir, afterRecOut, syft)
		if err != nil {
			t.Fatalf("post-recovery warm build failed: %v\n%s", err, afterRecStderr)
		}
		if _, present := afterRecR.Build.PhaseSeconds["fingerprint"]; present {
			t.Fatalf("post-recovery warm build should reuse refreshed digest record")
		}
	})

	// 5. Recovery from corrupt SBOM catalog while digest record is intact.
	t.Run("recovers and regenerates on corrupt catalog", func(t *testing.T) {
		sbomsDir := filepath.Join(cacheDir, "sboms")
		entries, err := os.ReadDir(sbomsDir)
		if err != nil {
			t.Fatal(err)
		}
		corrupted := 0
		for _, e := range entries {
			if e.IsDir() {
				if err := os.WriteFile(filepath.Join(sbomsDir, e.Name(), "sbom.cdx.json"), []byte("corrupted-sbom"), 0o644); err != nil {
					t.Fatal(err)
				}
				corrupted++
			}
		}
		if corrupted == 0 {
			t.Fatalf("expected at least one cached SBOM directory in %s", sbomsDir)
		}
		regenOut := filepath.Join(workspace, "out-corrupt-catalog")
		regenR, regenSBOM, regenStderr, err := runBuild(t, cacheDir, ctxDir, regenOut, syft)
		if err != nil {
			t.Fatalf("corrupt-catalog recovery failed: %v\n%s", err, regenStderr)
		}
		if regenR.SBOM.Cached {
			t.Fatalf("corrupt catalog must regenerate (sbom.cached=false)")
		}
		if regenR.FilesystemDigest != coldR.FilesystemDigest {
			t.Fatalf("regenerated digest = %s, want %s", regenR.FilesystemDigest, coldR.FilesystemDigest)
		}
		if _, present := regenR.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("corrupt catalog must force evidence + fingerprint recomputation")
		}
		if err := validateSBOM(regenSBOM); err != nil {
			t.Fatalf("regenerated SBOM invalid: %v", err)
		}
	})

	// 6. Reachable non-final stage snapshot miss invalidates warm reuse.
	t.Run("reachable snapshot miss recomputes evidence and fingerprint", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(ctxDir, "data.txt"), []byte("v2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		missOut := filepath.Join(workspace, "out-stage-miss")
		missR, _, missStderr, err := runBuild(t, cacheDir, ctxDir, missOut, syft)
		if err != nil {
			t.Fatalf("stage-miss build failed: %v\n%s", err, missStderr)
		}
		if missR.FilesystemDigest == coldR.FilesystemDigest {
			t.Fatalf("reachable stage edit produced identical filesystem digest %s", missR.FilesystemDigest)
		}
		if _, present := missR.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("reachable snapshot miss should compute fingerprint")
		}
	})

	// 7. Same-key snapshot replacement followed by an interrupted build before digest update:
	//    the subsequent warm build MUST detect the replacement CommitID and compute its bytes.
	t.Run("same-key snapshot replacement invalidated even if interrupted before digest update", func(t *testing.T) {
		repCache := filepath.Join(workspace, "rep-cache")
		repCtx := filepath.Join(workspace, "rep-ctx")
		if err := os.MkdirAll(repCtx, 0o755); err != nil {
			t.Fatal(err)
		}
		// Non-deterministic RUN writes fresh random bytes under the exact same instruction key.
		repDF := fmt.Sprintf("FROM %s\nRUN od -An -tx1 -N16 /dev/urandom > /stamp.txt\n", base)
		if err := os.WriteFile(filepath.Join(repCtx, "Dockerfile"), []byte(repDF), 0o644); err != nil {
			t.Fatal(err)
		}

		firstOut := filepath.Join(workspace, "rep-out-1")
		firstR, _, firstStderr, err := runBuild(t, repCache, repCtx, firstOut, syft)
		if err != nil {
			t.Fatalf("first replacement-test build failed: %v\n%s", err, firstStderr)
		}
		snapKey := firstR.Build.SnapshotSHA256
		snapDir := filepath.Join(repCache, "snapshots", snapKey)
		if _, err := os.Stat(filepath.Join(snapDir, "state.json")); err != nil {
			t.Fatalf("expected committed snapshot at %s: %v", snapDir, err)
		}

		// Delete ONLY the snapshot (keeping the old digest record intact), then run a replacement
		// build with a failing Syft executable so the replacement snapshot commits under the exact
		// same snapKey while stopping BEFORE any digest record update occurs.
		if err := os.RemoveAll(snapDir); err != nil {
			t.Fatal(err)
		}
		failSyft := filepath.Join(workspace, "fail-syft")
		if err := os.WriteFile(failSyft, []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		midOut := filepath.Join(workspace, "rep-out-interrupted")
		if _, _, _, err := runBuild(t, repCache, repCtx, midOut, failSyft, "--cataloger", "syft"); err == nil {
			t.Fatalf("interrupted replacement build unexpectedly succeeded")
		}
		if _, err := os.Stat(filepath.Join(snapDir, "state.json")); err != nil {
			t.Fatalf("replacement build did not commit replacement snapshot at %s: %v", snapDir, err)
		}

		// Warm build now hits the replacement snapshot under the SAME snapKey.
		// It MUST NOT reuse firstR's stale digest record; it must fingerprint the replacement bytes.
		warmOut := filepath.Join(workspace, "rep-out-warm")
		warmR, _, warmStderr, err := runBuild(t, repCache, repCtx, warmOut, syft)
		if err != nil {
			t.Fatalf("post-replacement warm build failed: %v\n%s", err, warmStderr)
		}
		if warmR.Build.SnapshotSHA256 != snapKey {
			t.Fatalf("replacement build snapshot key = %s, want same key %s", warmR.Build.SnapshotSHA256, snapKey)
		}
		if warmR.FilesystemDigest == firstR.FilesystemDigest {
			t.Fatalf("warm build reused stale digest %s instead of replacement snapshot bytes", warmR.FilesystemDigest)
		}
		if !strings.Contains(warmStderr, "cached RUN") {
			t.Fatalf("expected replacement snapshot to be a warm RUN hit; stderr:\n%s", warmStderr)
		}
		if _, present := warmR.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("expected replacement snapshot to miss digest cache and run fingerprint")
		}

		// Confirm --verify agrees with warmR's digest of the replacement snapshot.
		verifyOut := filepath.Join(workspace, "rep-out-verify")
		verifyR, _, verifyStderr, err := runBuild(t, repCache, repCtx, verifyOut, syft, "--verify")
		if err != nil {
			t.Fatalf("post-replacement --verify failed: %v\n%s", err, verifyStderr)
		}
		if verifyR.FilesystemDigest != warmR.FilesystemDigest {
			t.Fatalf("--verify digest = %s, want %s", verifyR.FilesystemDigest, warmR.FilesystemDigest)
		}
	})

	// 8. Batch mode warm reuse + --verify support.
	t.Run("batch mode supports warm digest reuse and --verify", func(t *testing.T) {
		batchCache := filepath.Join(workspace, "batch-cache")
		m1 := batchManifest{
			SchemaVersion:   batchManifestSchema,
			PrivateContexts: []string{ctxDir},
			Targets: []batchTarget{
				{ID: "final", Context: ctxDir, Dockerfile: "Dockerfile", Output: filepath.Join(workspace, "b-cold")},
			},
		}
		m1Path := filepath.Join(workspace, "m1.json")
		raw1, _ := json.Marshal(m1)
		_ = os.WriteFile(m1Path, raw1, 0o600)
		cmd1 := exec.CommandContext(t.Context(), binary, "build-batch", "--cache", batchCache, "--manifest", m1Path, "--syft", syft)
		if out, err := cmd1.CombinedOutput(); err != nil {
			t.Fatalf("batch cold build failed: %v\n%s", err, out)
		}

		m2 := batchManifest{
			SchemaVersion:   batchManifestSchema,
			PrivateContexts: []string{ctxDir},
			Targets: []batchTarget{
				{ID: "final", Context: ctxDir, Dockerfile: "Dockerfile", Output: filepath.Join(workspace, "b-warm")},
			},
		}
		m2Path := filepath.Join(workspace, "m2.json")
		raw2, _ := json.Marshal(m2)
		_ = os.WriteFile(m2Path, raw2, 0o600)
		cmd2 := exec.CommandContext(t.Context(), binary, "build-batch", "--cache", batchCache, "--manifest", m2Path, "--syft", syft)
		if out, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("batch warm build failed: %v\n%s", err, out)
		}
		warmReceiptBytes, err := os.ReadFile(filepath.Join(workspace, "b-warm", "receipt.json"))
		if err != nil {
			t.Fatal(err)
		}
		var bwR receipt
		if err := json.Unmarshal(warmReceiptBytes, &bwR); err != nil {
			t.Fatal(err)
		}
		if _, present := bwR.Build.PhaseSeconds["fingerprint"]; present {
			t.Fatalf("batch warm build should skip fingerprint phase, got %+v", bwR.Build.PhaseSeconds)
		}

		m3 := batchManifest{
			SchemaVersion:   batchManifestSchema,
			PrivateContexts: []string{ctxDir},
			Targets: []batchTarget{
				{ID: "final", Context: ctxDir, Dockerfile: "Dockerfile", Output: filepath.Join(workspace, "b-verify")},
			},
		}
		m3Path := filepath.Join(workspace, "m3.json")
		raw3, _ := json.Marshal(m3)
		_ = os.WriteFile(m3Path, raw3, 0o600)
		cmd3 := exec.CommandContext(t.Context(), binary, "build-batch", "--verify", "--cache", batchCache, "--manifest", m3Path, "--syft", syft)
		if out, err := cmd3.CombinedOutput(); err != nil {
			t.Fatalf("batch --verify build failed: %v\n%s", err, out)
		}
		verReceiptBytes, err := os.ReadFile(filepath.Join(workspace, "b-verify", "receipt.json"))
		if err != nil {
			t.Fatal(err)
		}
		var bvR receipt
		if err := json.Unmarshal(verReceiptBytes, &bvR); err != nil {
			t.Fatal(err)
		}
		if _, present := bvR.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("batch --verify build must compute fingerprint phase, got %+v", bvR.Build.PhaseSeconds)
		}
		if bvR.FilesystemDigest != bwR.FilesystemDigest {
			t.Fatalf("batch --verify digest = %s, want %s", bvR.FilesystemDigest, bwR.FilesystemDigest)
		}
	})

	// 9. Warm reuse vs --verify agrees across process umasks (022 vs 077) even when
	//    provenance and bundle evidence create /etc/bomscan directories and files.
	t.Run("warm reuse and --verify agree across umask 022 and 077", func(t *testing.T) {
		umaskCache := filepath.Join(workspace, "umask-cache")
		umaskCtx := filepath.Join(workspace, "umask-ctx")
		if err := os.MkdirAll(umaskCtx, 0o755); err != nil {
			t.Fatal(err)
		}
		// Copy /bin/busybox from Alpine into an empty scratch root so provenance creates
		// /etc, /etc/bomscan, and native-packages.cdx.json under the current worker umask.
		umaskDF := fmt.Sprintf("FROM %s AS builder\nRUN true\nFROM scratch\nCOPY --from=builder /bin/busybox /bin/busybox\n", base)
		if err := os.WriteFile(filepath.Join(umaskCtx, "Dockerfile"), []byte(umaskDF), 0o644); err != nil {
			t.Fatal(err)
		}
		runWithUmask := func(mask, outDir string, extra ...string) (receipt, string) {
			t.Helper()
			args := []string{binary, "build", "--cache", umaskCache, "--output", outDir, "--syft", syft}
			args = append(args, extra...)
			args = append(args, umaskCtx)
			shArgs := append([]string{"-c", fmt.Sprintf(`umask %s && exec "$@"`, mask), "_"}, args...)
			cmd := exec.CommandContext(t.Context(), "sh", shArgs...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("build (umask %s) failed: %v\n%s", mask, err, stderr.String())
			}
			raw, err := os.ReadFile(filepath.Join(outDir, "receipt.json"))
			if err != nil {
				t.Fatal(err)
			}
			var r receipt
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			return r, stderr.String()
		}

		cold022, _ := runWithUmask("022", filepath.Join(workspace, "umask-cold-022"))
		warm077, warmStderr := runWithUmask("077", filepath.Join(workspace, "umask-warm-077"))
		verify077, _ := runWithUmask("077", filepath.Join(workspace, "umask-verify-077"), "--verify")
		if _, present := warm077.Build.PhaseSeconds["fingerprint"]; present {
			t.Fatalf("warm build under umask 077 should skip fingerprint; stderr:\n%s", warmStderr)
		}
		if _, present := verify077.Build.PhaseSeconds["fingerprint"]; !present {
			t.Fatalf("--verify build under umask 077 must run fingerprint")
		}
		if warm077.FilesystemDigest != cold022.FilesystemDigest {
			t.Fatalf("warm umask 077 digest %s != cold umask 022 digest %s", warm077.FilesystemDigest, cold022.FilesystemDigest)
		}
		if verify077.FilesystemDigest != warm077.FilesystemDigest {
			t.Fatalf("--verify umask 077 digest %s != warm umask 077 digest %s", verify077.FilesystemDigest, warm077.FilesystemDigest)
		}
	})

	// 10. Existing Tier 2 snapshots (state.json without CommitID) migrate cleanly on
	//     the first build and achieve warm digest reuse on the second build.
	t.Run("legacy Tier 2 snapshots without CommitID migrate and warm-reuse", func(t *testing.T) {
		legacyCache := filepath.Join(workspace, "legacy-t2-cache")
		legacyCtx := filepath.Join(workspace, "legacy-t2-ctx")
		if err := os.MkdirAll(legacyCtx, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(legacyCtx, "a.txt"), []byte("alpha\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(legacyCtx, "b.txt"), []byte("beta\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		legacyDF := fmt.Sprintf("FROM %s\nCOPY a.txt /a.txt\nCOPY b.txt /b.txt\n", base)
		if err := os.WriteFile(filepath.Join(legacyCtx, "Dockerfile"), []byte(legacyDF), 0o644); err != nil {
			t.Fatal(err)
		}

		seedR, _, seedStderr, err := runBuild(t, legacyCache, legacyCtx, filepath.Join(workspace, "legacy-seed"), syft)
		if err != nil {
			t.Fatalf("legacy seed build failed: %v\n%s", err, seedStderr)
		}

		// Simulate a Tier 2 cache: strip CommitID from every snapshots/*/state.json and remove digests/.
		snaps, err := filepath.Glob(filepath.Join(legacyCache, "snapshots", "*", "state.json"))
		if err != nil || len(snaps) == 0 {
			t.Fatalf("expected committed snapshots to rewrite, found %d (err=%v)", len(snaps), err)
		}
		for _, statePath := range snaps {
			raw, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			delete(doc, "CommitID")
			stripped, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath, stripped, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.RemoveAll(filepath.Join(legacyCache, "digests")); err != nil {
			t.Fatal(err)
		}

		// First build against the Tier 2 cache backfills CommitIDs and records the stack digest.
		firstR, _, firstStderr, err := runBuild(t, legacyCache, legacyCtx, filepath.Join(workspace, "legacy-first"), syft)
		if err != nil {
			t.Fatalf("first build on Tier 2 cache failed: %v\n%s", err, firstStderr)
		}
		if firstR.FilesystemDigest != seedR.FilesystemDigest {
			t.Fatalf("first migrated build digest %s != seed %s", firstR.FilesystemDigest, seedR.FilesystemDigest)
		}

		// Second build MUST achieve warm digest reuse (skipping fingerprint).
		secondR, _, secondStderr, err := runBuild(t, legacyCache, legacyCtx, filepath.Join(workspace, "legacy-second"), syft)
		if err != nil {
			t.Fatalf("second build on Tier 2 cache failed: %v\n%s", err, secondStderr)
		}
		if secondR.FilesystemDigest != seedR.FilesystemDigest {
			t.Fatalf("second migrated build digest %s != seed %s", secondR.FilesystemDigest, seedR.FilesystemDigest)
		}
		if _, present := secondR.Build.PhaseSeconds["fingerprint"]; present {
			t.Fatalf("second build after Tier 2 cache migration should skip fingerprint; stderr:\n%s", secondStderr)
		}
		if !strings.Contains(secondStderr, "cached production SBOM") {
			t.Fatalf("expected cached production SBOM on second build; stderr:\n%s", secondStderr)
		}
	})
}
