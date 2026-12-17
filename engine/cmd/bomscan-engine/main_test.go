package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testBuildContextLinks(t *testing.T, binary, syft string) {
	workspace := t.TempDir()
	target := filepath.Join(workspace, "outside.txt")
	if err := os.WriteFile(target, []byte("PRIVATE_MARKER extra words\n"), 0600); err != nil {
		t.Fatal(err)
	}
	build := func(t *testing.T, dir string) ([]byte, error) {
		args := []string{"build", "--syft", syft, "--cache", filepath.Join(workspace, "cache"),
			"--output", filepath.Join(t.TempDir(), "out"), dir}
		return exec.CommandContext(t.Context(), binary, args...).CombinedOutput()
	}
	for _, name := range []string{"Dockerfile", "Dockerfile.dockerignore", ".dockerignore"} {
		for kind, link := range map[string]string{"relative": "../outside.txt", "absolute": target} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				dir, err := os.MkdirTemp(workspace, "context-")
				if err != nil {
					t.Fatal(err)
				}
				if name != "Dockerfile" {
					if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0644); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(link, filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
				fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fd)
				if _, err := unix.InotifyAddWatch(fd, target, unix.IN_OPEN); err != nil {
					t.Fatal(err)
				}
				output, err := build(t, dir)
				if _, readErr := unix.Read(fd, make([]byte, unix.SizeofInotifyEvent)); readErr != unix.EAGAIN {
					t.Errorf("expected no opens of the target, inotify read returned %v", readErr)
				}
				logs := string(output)
				if err == nil || !strings.Contains(logs, "Dockerfile") || !strings.Contains(logs, name) ||
					!strings.Contains(logs, "outside the build context") ||
					strings.Contains(logs, "PRIVATE_MARKER") || strings.Contains(logs, "outside.txt") {
					t.Fatalf("expected a confined build error, got %v\n%s", err, logs)
				}
			})
		}
	}
	t.Run("inside", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "recipe"), []byte("FROM scratch\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("recipe", filepath.Join(dir, "Dockerfile")); err != nil {
			t.Fatal(err)
		}
		if output, err := build(t, dir); err != nil {
			t.Fatalf("build with an in-context Dockerfile link: %v\n%s", err, output)
		}
	})
}

func TestProductionArtifacts(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native CLI builds with the real Syft cataloger")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("native image builds require Linux")
	}
	syft, err := exec.LookPath(syft)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := filepath.Abs("../..")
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
	t.Run("build context links", func(t *testing.T) {
		testBuildContextLinks(t, binary, syft)
	})
	buildContext := filepath.Join(workspace, "context")
	if err := os.CopyFS(buildContext, os.DirFS(filepath.Join(repository, "examples/production"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buildContext, "cache-nonce"), []byte(workspace), 0600); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(buildContext, "Dockerfile")
	recipe, err := os.ReadFile(recipePath)
	if err != nil {
		t.Fatal(err)
	}
	var base string
	if _, err := fmt.Sscanf(string(recipe), "FROM %s AS builder", &base); err != nil {
		t.Fatalf("read example base image: %v", err)
	}
	if override := os.Getenv("BOMSCAN_E2E_BASE"); override != "" {
		recipe = bytes.ReplaceAll(recipe, []byte("FROM "+base+" AS "), []byte("FROM "+override+" AS "))
		base = override
	}
	recipe = append(recipe, []byte("\nCOPY cache-nonce /test-build-id\n")...)
	if err := os.WriteFile(recipePath, recipe, 0644); err != nil {
		t.Fatal(err)
	}
	// Use bomscan's normal persistent cache: its mapped image owners cannot be
	// removed by the host test user's TempDir cleanup.
	arguments := func(output string) []string {
		return []string{"build", "--file", "Dockerfile", "--target", "production", "--syft", syft, "--output", output, buildContext}
	}
	run := func(output string, environment ...string) (receipt, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		command := exec.CommandContext(ctx, binary, arguments(output)...)
		command.Dir = workspace
		command.Env = append(os.Environ(), environment...)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		if err := command.Run(); err != nil {
			t.Fatalf("build production image: %v\n%s", err, &stderr)
		}
		var result receipt
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("CLI receipt: %v\n%s", err, &stdout)
		}
		return result, stderr.String()
	}

	firstOutput := filepath.Join(workspace, "first")
	ambientConfig := filepath.Join(workspace, ".syft.yaml")
	if err := os.WriteFile(ambientConfig, []byte("exclude: [\"./app/**\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first, firstLogs := run(firstOutput)
	if first.SBOM.Cached {
		t.Fatal("fresh fixture skipped the real cataloger")
	}
	if err := os.Remove(ambientConfig); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(firstLogs, "\n  RUN\n") {
		t.Fatal("fresh fixture did not execute build commands")
	}
	if first.Build == nil || !slices.Equal(first.Build.Stages, []string{"builder", "production"}) {
		t.Fatalf("unexpected executed stages: %+v", first.Build)
	}
	assertProductionArtifacts(t, firstOutput, first, "1.2.3")

	secondOutput := filepath.Join(workspace, "second")
	second, logs := run(secondOutput, "SYFT_EXCLUDE=./app/**")
	assertProductionArtifacts(t, secondOutput, second, "1.2.3")
	if second.FilesystemDigest != first.FilesystemDigest {
		t.Fatalf("unchanged rebuild digest changed: %s -> %s", first.FilesystemDigest, second.FilesystemDigest)
	}
	if !second.SBOM.Cached || second.SBOM.SHA256 != first.SBOM.SHA256 {
		t.Fatal("unchanged production bytes did not reuse the exact catalog")
	}
	if !strings.Contains(strings.ToLower(logs), "cached run") {
		t.Fatalf("unchanged rebuild did not reuse RUN snapshots:\n%s", logs)
	}
	t.Run("concurrent catalogs share build cache", func(t *testing.T) {
		var results [2]struct {
			stdout []byte
			err    error
			output string
		}
		var workers sync.WaitGroup
		for i := range results {
			workers.Go(func() {
				results[i].output = filepath.Join(workspace, fmt.Sprintf("concurrent-%d", i))
				command := exec.CommandContext(t.Context(), binary, arguments(results[i].output)...)
				results[i].stdout, results[i].err = command.Output()
			})
		}
		workers.Wait()
		for _, result := range results {
			if result.err != nil {
				t.Fatal(result.err)
			}
			var concurrent receipt
			if err := json.Unmarshal(result.stdout, &concurrent); err != nil {
				t.Fatal(err)
			}
			if concurrent.FilesystemDigest != first.FilesystemDigest {
				t.Fatal("concurrent build changed the production filesystem")
			}
			assertProductionArtifacts(t, result.output, concurrent, "1.2.3")
		}
	})

	if err := os.WriteFile(filepath.Join(buildContext, "runtime-package.json"), []byte("{\"name\":\"runtime-only\",\"version\":\"1.2.4\"}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	thirdOutput := filepath.Join(workspace, "changed")
	third, _ := run(thirdOutput, "SYFT_EXCLUDE=./app/**")
	if third.FilesystemDigest == first.FilesystemDigest {
		t.Fatal("changed shipped package reused the old image digest")
	}
	if third.SBOM.Cached {
		t.Fatal("changed production bytes reused the old catalog")
	}
	assertProductionArtifacts(t, thirdOutput, third, "1.2.4")

	t.Run("failed commands publish no output", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile"), []byte("FROM "+base+" AS production\nRUN exit 7\n"), 0644); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(workspace, "failed")
		command := exec.CommandContext(t.Context(), binary, arguments(output)...)
		logs, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(logs), "exit status 7") {
			t.Fatalf("expected the actual image command to fail: %v\n%s", err, logs)
		}
		assertNoPublishedOutput(t, workspace, output)
	})

	t.Run("STOPSIGNAL does not mutate production filesystem and validates expanded ARG", func(t *testing.T) {
		noStop := filepath.Join(buildContext, "Dockerfile.nostop")
		withStop := filepath.Join(buildContext, "Dockerfile.stop")
		baseContent := "FROM scratch AS production\nCOPY runtime-package.json /app/package.json\n"
		if err := os.WriteFile(noStop, []byte(baseContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(withStop, []byte(baseContent+"ARG SIG=SIGTERM\nSTOPSIGNAL $SIG\n"), 0644); err != nil {
			t.Fatal(err)
		}
		buildFile := func(dockerfile, out string, extra ...string) (receipt, []byte, error) {
			args := []string{"build", "--file", dockerfile, "--target", "production", "--syft", syft, "--output", out}
			args = append(args, extra...)
			args = append(args, buildContext)
			cmd := exec.CommandContext(t.Context(), binary, args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err != nil {
				return receipt{}, stderr.Bytes(), err
			}
			var r receipt
			if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			return r, stderr.Bytes(), nil
		}
		plain, logs, err := buildFile(noStop, filepath.Join(workspace, "stop-plain"))
		if err != nil {
			t.Fatalf("plain build failed: %v\n%s", err, logs)
		}
		stopped, logs, err := buildFile(withStop, filepath.Join(workspace, "stop-valid"))
		if err != nil {
			t.Fatalf("STOPSIGNAL build failed: %v\n%s", err, logs)
		}
		if stopped.FilesystemDigest != plain.FilesystemDigest {
			t.Fatalf("STOPSIGNAL changed filesystem digest: %s != %s", stopped.FilesystemDigest, plain.FilesystemDigest)
		}
		badOut := filepath.Join(workspace, "stop-invalid")
		if _, logs, err := buildFile(withStop, badOut, "--build-arg", "SIG=INVALID"); err == nil || !strings.Contains(string(logs), "invalid signal") {
			t.Fatalf("expected invalid expanded STOPSIGNAL failure, got err=%v logs:\n%s", err, logs)
		}
		assertNoPublishedOutput(t, workspace, badOut)
	})

	t.Run("unsupported instructions publish no output", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile"), []byte("FROM scratch AS production\nADD runtime-package.json /app/\n"), 0644); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(workspace, "unsupported")
		command := exec.CommandContext(t.Context(), binary, arguments(output)...)
		logs, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(logs), "Dockerfile:2: unsupported instruction ADD") {
			t.Fatalf("expected located preflight rejection: %v\n%s", err, logs)
		}
		assertNoPublishedOutput(t, workspace, output)
	})

	t.Run("cancelled commands publish no output", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile"), []byte("FROM "+base+" AS production\nRUN printf 'bomscan-cancellation-ready\\n'; sleep 600\n"), 0644); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(workspace, "cancelled")
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		command := exec.CommandContext(ctx, binary, arguments(output)...)
		stderr, err := command.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		ready := make(chan struct{}, 1)
		readDone := make(chan error, 1)
		var logs bytes.Buffer
		go func() {
			scanner := bufio.NewScanner(stderr)
			for scanner.Scan() {
				line := scanner.Text()
				fmt.Fprintln(&logs, line)
				if line == "bomscan-cancellation-ready" {
					ready <- struct{}{}
				}
			}
			readDone <- scanner.Err()
		}()
		waitDone := make(chan error, 1)
		go func() { waitDone <- command.Wait() }()
		select {
		case <-ready:
			if err := command.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
		case err := <-waitDone:
			<-readDone
			t.Fatalf("command exited before RUN readiness: %v\n%s", err, &logs)
		case <-ctx.Done():
			<-waitDone
			<-readDone
			t.Fatal("image command never became ready for cancellation")
		}
		if err := <-waitDone; err == nil {
			t.Fatal("interrupted build succeeded")
		}
		if err := <-readDone; err != nil && !errors.Is(err, os.ErrClosed) {
			t.Fatal(err)
		}
		assertNoPublishedOutput(t, workspace, output)
	})

	t.Run("a killed parent ends the engine, its worker and RUN", func(t *testing.T) {
		gone := exec.CommandContext(t.Context(), binary, "version")
		gone.Env = append(os.Environ(), "BOMSCAN_ENGINE_PARENT=1")
		if logs, err := gone.CombinedOutput(); err == nil || !strings.Contains(string(logs), "has exited") {
			t.Fatalf("engine ran although its parent had exited: %v\n%s", err, logs)
		}
		if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile"), []byte("FROM "+base+" AS production\nRUN printf 'bomscan-orphan-ready\\n'; sleep 600\n"), 0644); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(workspace, "orphaned")
		// The shell stands in for the server: it starts the engine like the server does, then dies.
		parent := exec.Command("sh", "-c", `BOMSCAN_ENGINE_PARENT=$$ "$@" & wait`, "sh")
		parent.Args = append(parent.Args, append([]string{binary}, arguments(output)...)...)
		stderr, err := parent.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := parent.Start(); err != nil {
			t.Fatal(err)
		}
		var tree []int
		defer func() {
			for _, pid := range tree {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}()
		ready := make(chan struct{}, 1)
		var logs bytes.Buffer
		var mu sync.Mutex
		go func() {
			scanner := bufio.NewScanner(stderr)
			for scanner.Scan() {
				mu.Lock()
				fmt.Fprintln(&logs, scanner.Text())
				mu.Unlock()
				if scanner.Text() == "bomscan-orphan-ready" {
					ready <- struct{}{}
				}
			}
		}()
		select {
		case <-ready:
		case <-time.After(time.Minute):
			_ = parent.Process.Kill()
			mu.Lock()
			defer mu.Unlock()
			t.Fatalf("RUN never became ready:\n%s", &logs)
		}
		tree = descendants(t, parent.Process.Pid)
		// The engine, the worker (re-executed in place) and at least RUN's shell and sleep.
		if len(tree) < 3 {
			t.Fatalf("process tree under the parent = %v", tree)
		}
		if err := parent.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = parent.Wait()
		deadline := time.Now().Add(30 * time.Second)
		for _, pid := range tree {
			for alive(pid) {
				if time.Now().After(deadline) {
					mu.Lock()
					defer mu.Unlock()
					t.Fatalf("process %d outlived the killed parent:\n%s", pid, &logs)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		assertNoPublishedOutput(t, workspace, output)
	})
}

func TestConcurrentStages(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native CLI builds with the real Syft cataloger")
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
	buildContext := filepath.Join(workspace, "context")
	if err := os.MkdirAll(buildContext, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buildContext, "left.json"), []byte(`{"name":"left-pkg","version":"1.0.0"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buildContext, "right.json"), []byte(`{"name":"right-pkg","version":"2.0.0"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Deterministic 4-stage DAG:
	// Right can start before its COPY from left. bind-src feeds final via RUN --mount=type=bind.
	// final combines FROM left, COPY --from=right, and bind from bind-src.
	dockerfile := fmt.Sprintf(`ARG CACHE_BUST=1
FROM %[1]s AS bind-src
RUN mkdir -p /bind && printf 'bound-ok' > /bind/flag

FROM %[1]s AS left
ARG CACHE_BUST
COPY left.json /tmp/left.json
RUN printf 'stage-left-start\n'; sleep 0.6; mkdir -p /out/node_modules/left-pkg; cp /tmp/left.json /out/node_modules/left-pkg/package.json; printf 'stage-left-end\n'

FROM %[1]s AS right
ARG CACHE_BUST
COPY right.json /tmp/right.json
RUN printf 'stage-right-start\n'; sleep 0.6; mkdir -p /out/node_modules/right-pkg; cp /tmp/right.json /out/node_modules/right-pkg/package.json; printf 'stage-right-end\n'
COPY --from=left /out/node_modules/left-pkg/package.json /tmp/left-built.json
RUN grep -q left-pkg /tmp/left-built.json

FROM %[1]s AS unused
RUN exit 42

FROM left AS production
RUN --mount=type=bind,from=right,source=/tmp,target=/mnt/right grep -q left-pkg /mnt/right/left-built.json
COPY --from=right /out/node_modules/right-pkg /out/node_modules/right-pkg
RUN --mount=type=bind,from=bind-src,source=/bind,target=/mnt/bind sh -c 'test "$(cat /mnt/bind/flag)" = "bound-ok" && cp /mnt/bind/flag /out/flag'
`, base)
	if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatal(err)
	}

	runBuild := func(name string, concurrency int, cacheBust string) (receipt, string, time.Duration) {
		t.Helper()
		output := filepath.Join(workspace, name)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary,
			"build", "--file", "Dockerfile", "--target", "production",
			"--stage-concurrency", strconv.Itoa(concurrency),
			"--build-arg", "CACHE_BUST="+cacheBust,
			"--syft", syft, "--output", output, buildContext,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		started := time.Now()
		if err := cmd.Run(); err != nil {
			t.Fatalf("build %s (concurrency=%d): %v\n%s", name, concurrency, err, &stderr)
		}
		elapsed := time.Since(started)
		var res receipt
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode receipt %s: %v\n%s", name, err, &stdout)
		}
		return res, stderr.String(), elapsed
	}

	nonce := fmt.Sprintf("%s-%d", filepath.Base(filepath.Dir(workspace)), time.Now().UnixNano())
	serial, _, _ := runBuild("serial", 1, nonce+"-serial")
	parallel, parallelLogs, _ := runBuild("parallel", 2, nonce+"-parallel")

	if serial.Build == nil || parallel.Build == nil || !slices.Equal(serial.Build.Stages, parallel.Build.Stages) {
		t.Fatalf("stage order differed: serial=%+v parallel=%+v", serial.Build, parallel.Build)
	}
	if slices.Contains(parallel.Build.Stages, "unused") {
		t.Fatalf("unreachable stage executed: %v", parallel.Build.Stages)
	}
	if serial.FilesystemDigest != parallel.FilesystemDigest {
		t.Fatalf("filesystem digest differed: serial=%s parallel=%s", serial.FilesystemDigest, parallel.FilesystemDigest)
	}
	if serial.SBOM.SHA256 != parallel.SBOM.SHA256 {
		t.Fatalf("SBOM differed between serial and concurrent execution: %s != %s", serial.SBOM.SHA256, parallel.SBOM.SHA256)
	}
	sbomBytes, err := os.ReadFile(filepath.Join(workspace, "parallel", parallel.SBOM.File))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sbomBytes), "pkg:npm/left-pkg@1.0.0") || !strings.Contains(string(sbomBytes), "pkg:npm/right-pkg@2.0.0") {
		t.Fatalf("concurrent build SBOM missing expected stage packages:\n%s", sbomBytes)
	}

	// The producer and the independent part of its consumer should overlap.
	leftStart := strings.Index(parallelLogs, "stage-left-start")
	rightStart := strings.Index(parallelLogs, "stage-right-start")
	leftEnd := strings.Index(parallelLogs, "stage-left-end")
	rightEnd := strings.Index(parallelLogs, "stage-right-end")
	if leftStart < 0 || rightStart < 0 || leftEnd < 0 || rightEnd < 0 {
		t.Fatalf("missing stage markers in logs:\n%s", parallelLogs)
	}
	if !(leftStart < rightEnd && rightStart < leftEnd) {
		t.Fatalf("independent stages did not overlap (left=%d..%d right=%d..%d):\n%s", leftStart, leftEnd, rightStart, rightEnd, parallelLogs)
	}

	t.Run("shared writable cache mount preserves serial stage order", func(t *testing.T) {
		cacheID := "order-" + nonce
		cacheRecipe := fmt.Sprintf(`FROM %[1]s AS first
RUN --mount=type=cache,id=%[2]s,target=/cache sh -c 'sleep 0.25; printf "first\n" > /cache/order.txt'

FROM %[1]s AS second
RUN --mount=type=cache,id=%[2]s,target=/cache sh -c 'printf "second\n" >> /cache/order.txt; mkdir -p /out; cp /cache/order.txt /out/order.txt'
COPY --from=first /etc/alpine-release /tmp/release

FROM %[1]s AS production
COPY --from=first /etc/alpine-release /tmp/a
COPY --from=second /out/order.txt /out/order.txt
RUN test "$(tr '\n' ',' < /out/order.txt)" = "first,second,"
`, base, cacheID)
		if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile.cache"), []byte(cacheRecipe), 0o644); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(workspace, "cache-order")
		cmd := exec.CommandContext(t.Context(), binary,
			"build", "--file", "Dockerfile.cache", "--target", "production",
			"--stage-concurrency", "2", "--syft", syft, "--output", output, buildContext,
		)
		if logs, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("shared cache mount lost serial order: %v\n%s", err, logs)
		}
	})

	t.Run("sibling stage failure cancels and joins running sibling", func(t *testing.T) {
		sleepMarker := "7921"
		failRecipe := fmt.Sprintf(`FROM %[1]s AS slow
RUN printf 'bomscan-sibling-ready\n'; sleep %[2]s

FROM %[1]s AS broken
RUN sleep 0.2; exit 9

FROM %[1]s AS production
COPY --from=slow /etc/alpine-release /a
COPY --from=broken /etc/alpine-release /b
`, base, sleepMarker)
		if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile.fail"), []byte(failRecipe), 0o644); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(workspace, "sibling-fail")
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary,
			"build", "--file", "Dockerfile.fail", "--target", "production",
			"--stage-concurrency", "2", "--syft", syft, "--output", output, buildContext,
		)
		logs, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(logs), "exit status 9") {
			t.Fatalf("expected sibling failure exit status 9: %v\n%s", err, logs)
		}
		assertNoPublishedOutput(t, workspace, output)
		if leftovers := findCmdlineProcesses(t, "sleep", sleepMarker); len(leftovers) != 0 {
			t.Fatalf("sibling sleep process survived build failure: %v", leftovers)
		}
	})
}

func TestSpeculativeCatalogNativeBuild(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native CLI builds with the real Syft cataloger")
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

	callsLog := filepath.Join(workspace, "syft-calls.log")
	wrapper := filepath.Join(workspace, "syft-wrapper")
	script := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\necho invoked >> %q\nexec %q \"$@\"\n", callsLog, syft)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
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

	buildContext := filepath.Join(workspace, "context")
	if err := os.MkdirAll(buildContext, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buildContext, "package.json"), []byte(`{"name":"spec-native","version":"3.1.4","license":"MIT"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dockerfile := fmt.Sprintf(`FROM %s AS production
ARG RUN_NONCE=one
COPY package.json /app/node_modules/spec-native/package.json
RUN test -n "$RUN_NONCE" && printf 'ok' > /app/marker
`, base)
	if err := os.WriteFile(filepath.Join(buildContext, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatal(err)
	}

	runBuild := func(name, nonce string) receipt {
		t.Helper()
		output := filepath.Join(workspace, name)
		cmd := exec.CommandContext(t.Context(), binary,
			"build", "--file", "Dockerfile", "--target", "production",
			"--build-arg", "RUN_NONCE="+nonce,
			"--cataloger", "syft", "--syft", wrapper, "--output", output, buildContext,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, stderr.String())
		}
		var res receipt
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode receipt %s: %v\n%s", name, err, stdout.String())
		}
		return res
	}

	seed := fmt.Sprintf("%s-%d", filepath.Base(filepath.Dir(workspace)), time.Now().UnixNano())
	// 1. Fresh build (snapshot miss -> overlap path) catalogs with real Syft.
	r1 := runBuild("cold", seed+"-a")
	if r1.SBOM.Cached {
		t.Fatal("fresh build unexpectedly reported cached SBOM")
	}
	if calls := readCalls(); calls != 1 {
		t.Fatalf("fresh build Syft calls = %d, want 1", calls)
	}

	// 2. Warm rebuild (all snapshots hit, valid SBOM cache) NEVER invokes Syft.
	r2 := runBuild("warm", seed+"-a")
	if !r2.SBOM.Cached || r2.FilesystemDigest != r1.FilesystemDigest || r2.SBOM.SHA256 != r1.SBOM.SHA256 {
		t.Fatalf("warm rebuild failed cache reuse: r1=%+v r2=%+v", r1, r2)
	}
	if calls := readCalls(); calls != 1 {
		t.Fatalf("warm rebuild invoked Syft: calls = %d, want 1", calls)
	}

	// 3. Snapshot miss (new RUN_NONCE) that produces identical filesystem bytes
	//    reuses the verified cached SBOM (discarding any speculative scan).
	r3 := runBuild("same-bytes", seed+"-b")
	if !r3.SBOM.Cached || r3.FilesystemDigest != r1.FilesystemDigest || r3.SBOM.SHA256 != r1.SBOM.SHA256 {
		t.Fatalf("snapshot miss with identical filesystem did not reuse verified SBOM: r1=%+v r3=%+v", r1, r3)
	}
}

func findCmdlineProcesses(t *testing.T, parts ...string) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var matched []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(string(raw), "\x00")
		ok := true
		for _, p := range parts {
			if !slices.Contains(args, p) {
				ok = false
				break
			}
		}
		if ok {
			matched = append(matched, pid)
		}
	}
	return matched
}

// descendants lists every process below parent, read from /proc.
func descendants(t *testing.T, parent int) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	children := make(map[int][]int)
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		// The command name may contain spaces; fields after its closing parenthesis are fixed.
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) > 1 {
			if ppid, err := strconv.Atoi(fields[1]); err == nil {
				children[ppid] = append(children[ppid], pid)
			}
		}
	}
	var found []int
	for queue := children[parent]; len(queue) > 0; queue = queue[1:] {
		found = append(found, queue[0])
		queue = append(queue, children[queue[0]]...)
	}
	return found
}

// alive treats a zombie as gone: its parent, not the kernel, still has to reap it.
func alive(pid int) bool {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	return len(fields) > 0 && fields[0] != "Z"
}

func assertProductionArtifacts(t *testing.T, output string, result receipt, version string) {
	t.Helper()
	recorded, err := os.ReadFile(filepath.Join(output, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved receipt
	if err := json.Unmarshal(recorded, &saved); err != nil || saved.FilesystemDigest != result.FilesystemDigest || saved.SBOM != result.SBOM {
		t.Fatalf("published receipt differs from CLI result: %v", err)
	}
	if !strings.HasPrefix(result.FilesystemDigest, "sha256:") {
		t.Fatal("missing canonical filesystem digest")
	}
	if _, err := os.Stat(filepath.Join(output, "image")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("build materialized an OCI image: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(output, result.SBOM.File))
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), filepath.Dir(output)) || strings.Contains(string(data), filepath.Join(cache, "bomscan")) {
		t.Fatal("SBOM exposes a temporary host path")
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != result.SBOM.SHA256 {
		t.Fatal("receipt does not identify the generated SBOM")
	}
	var bom struct {
		BomFormat string `json:"bomFormat"`
		Metadata  struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.Metadata.Component.Name != "filesystem@"+result.FilesystemDigest {
		t.Fatalf("SBOM source does not identify the filesystem digest: %s", bom.Metadata.Component.Name)
	}
	found := make(map[string]bool)
	for _, component := range bom.Components {
		found[component.PURL] = true
		if component.Name == "builder-only" {
			t.Error("SBOM includes a builder-only dependency")
		}
	}
	if bom.BomFormat != "CycloneDX" || !found["pkg:npm/runtime-only@"+version] || !found["pkg:npm/bundle-only@2.3.4"] {
		t.Fatalf("real Syft SBOM omitted production package evidence: %v", found)
	}
}

func assertNoPublishedOutput(t *testing.T, parent, output string) {
	t.Helper()
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed build left output: %v", err)
	}
	staging, err := filepath.Glob(filepath.Join(parent, ".bomscan-*"))
	if err != nil || len(staging) != 0 {
		t.Fatalf("failed build left staging directories %v: %v", staging, err)
	}
}
