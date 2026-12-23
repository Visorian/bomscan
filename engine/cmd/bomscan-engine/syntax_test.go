package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Dockerfile checks itself in its RUN instructions. docs/development.md explains
// how to build it with BuildKit.
func TestDockerfileSyntaxMatchesBuildKit(t *testing.T) {
	syft := os.Getenv("BOMSCAN_E2E_SYFT")
	if syft == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native CLI builds with the real Syft cataloger")
	}
	workspace := t.TempDir()
	binary := filepath.Join(workspace, "bomscan")
	compile := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	compile.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile real CLI: %v\n%s", err, output)
	}
	buildContext := filepath.Join(workspace, "context")
	if err := os.CopyFS(buildContext, os.DirFS("testdata/syntax")); err != nil {
		t.Fatal(err)
	}
	// Git does not record the mode of a directory.
	for name, mode := range map[string]os.FileMode{"apps": 0o711, "apps/web": 0o750} {
		if err := os.Chmod(filepath.Join(buildContext, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if base := os.Getenv("BOMSCAN_E2E_BASE"); base != "" {
		file := filepath.Join(buildContext, "Dockerfile")
		dockerfile, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, bytes.ReplaceAll(dockerfile, []byte("alpine:3.22"), []byte(base)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	archive := syntaxArchive(t)
	if err := os.WriteFile(filepath.Join(buildContext, "archive.tar.gz"), archive, 0o644); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }))
	defer server.Close()
	build := func(checksum string) (string, error) {
		output, err := exec.CommandContext(t.Context(), binary, "build", "--syft", syft,
			"--build-arg", "URL="+server.URL,
			"--build-arg", "SHA256="+checksum,
			"--build-arg", "NONCE="+workspace,
			"--output", filepath.Join(t.TempDir(), "out"), buildContext).CombinedOutput()
		return string(output), err
	}

	if output, err := build(strings.Repeat("0", 64)); err == nil || !strings.Contains(output, "the checksum is sha256:") {
		t.Fatalf("expected a rejected download, got %v\n%s", err, output)
	}
	if output, err := build(fmt.Sprintf("%x", sha256.Sum256(archive))); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	if _, err := os.Stat(filepath.Join(buildContext, "new")); err == nil {
		t.Fatal("RUN wrote to the build context")
	}
	if _, err := os.Stat(filepath.Join(buildContext, "triggered.txt")); err != nil {
		t.Fatalf("RUN changed the build context: %v", err)
	}
}

func syntaxArchive(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	modified := time.Unix(1700000000, 0)
	for _, header := range []tar.Header{
		{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "fixture"}},
		{Typeflag: tar.TypeDir, Name: "tree/", Mode: 0o750, ModTime: modified},
		{Typeflag: tar.TypeReg, Name: "tree/file", Mode: 0o640, Uid: 1234, Gid: 1234, Size: 7, ModTime: modified},
		{Typeflag: tar.TypeReg, Name: "tree/.wh.file", Mode: 0o644, ModTime: modified},
		{Typeflag: tar.TypeSymlink, Name: "tree/link", Linkname: "file", ModTime: modified},
	} {
		if err := archive.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := archive.Write([]byte("content")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
