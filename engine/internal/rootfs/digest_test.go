package rootfs

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type cancelWriter struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (w *cancelWriter) Write(data []byte) (int, error) {
	n, err := w.Buffer.Write(data)
	if w.Len() >= 1024 {
		w.cancel()
	}
	return n, err
}

func TestFilesystemDigest(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "app"), 0750); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "app/runtime")
	if err := os.WriteFile(file, []byte("production"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(root, "app/runtime-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/app/runtime", filepath.Join(root, "entry")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(file, "user.overlay.test", []byte("private"), 0); err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	if err := writeTar(t.Context(), root, &buffer); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(buffer.Bytes())
	digest, err := Digest(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if digest.Hex != hex.EncodeToString(want[:]) {
		t.Fatal("digest does not identify canonical filesystem stream")
	}
	tr := tar.NewReader(&buffer)
	entries := make(map[string]*tar.Header)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[h.Name] = h
		if h.Name == "app/runtime" {
			data, err := io.ReadAll(tr)
			if err != nil || string(data) != "production" {
				t.Fatalf("runtime bytes: %q %v", data, err)
			}
		}
	}
	if len(entries) != 4 || entries["app/runtime"].Mode != 0755 || entries["app"].Mode != 0750 || entries["app/runtime-link"].Typeflag != tar.TypeLink || entries["app/runtime-link"].Linkname != "app/runtime" || entries["entry"].Linkname != "/app/runtime" || len(entries["app/runtime"].Xattrs) != 0 {
		t.Fatalf("filesystem metadata changed: %+v", entries)
	}
	if entries["app/runtime"].Uid != os.Getuid() || entries["app/runtime"].Gid != os.Getgid() {
		t.Fatal("filesystem ownership changed")
	}
	if err := os.Chtimes(file, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	again, err := Digest(t.Context(), root)
	if err != nil || again != digest {
		t.Fatalf("timestamps changed content identity: %v %v", again, err)
	}
	if err := os.WriteFile(file, []byte("changed runtime"), 0755); err != nil {
		t.Fatal(err)
	}
	changed, err := Digest(t.Context(), root)
	if err != nil || changed == digest {
		t.Fatalf("changed bytes reused digest: %v %v", changed, err)
	}
}

func TestFilesystemDigestStopsAfterCancellation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "large"), make([]byte, 1<<20), 0644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	writer := &cancelWriter{cancel: cancel}
	if err := writeTar(ctx, root, writer); !errors.Is(err, context.Canceled) {
		t.Fatalf("ignored cancellation: %v", err)
	}
	if writer.Len() >= 1<<20 {
		t.Fatal("read entire file after cancellation")
	}
}

func TestDigestParallelParityWithWriteTar(t *testing.T) {
	root := t.TempDir()

	// Create >200 entries across multiple batches exercising every tar header
	// corner case: empty/small/512B/large (>64 KiB) files, hardlinks to small
	// and large files, short and >120-char PAX symlinks, >120 and >260-char
	// PAX paths, non-ASCII UTF-8 names, and xattrs.
	for i := range 140 {
		dir := filepath.Join(root, fmt.Sprintf("pkg-%02d", i%10))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		var content []byte
		switch i % 4 {
		case 0:
			content = nil
		case 1:
			content = bytes.Repeat([]byte{byte('a' + i%26)}, 512)
		case 2:
			content = []byte(fmt.Sprintf("entry-%d-payload\n", i))
		case 3:
			content = bytes.Repeat([]byte(fmt.Sprintf("chunk-%03d-", i)), 300)
		}
		p := filepath.Join(dir, fmt.Sprintf("file-%03d.dat", i))
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Hardlinks to small file and large (>64 KiB) file across batches.
	smallOrig := filepath.Join(root, "pkg-00", "small-orig.txt")
	if err := os.WriteFile(smallOrig, []byte("shared-small-inode"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(smallOrig, filepath.Join(root, "pkg-09", "small-link.txt")); err != nil {
		t.Fatal(err)
	}
	largeOrig := filepath.Join(root, "pkg-01", "large-orig.bin")
	largePayload := bytes.Repeat([]byte("0123456789abcdef"), 6000) // 96 KiB (> 64 KiB inline threshold)
	if err := os.WriteFile(largeOrig, largePayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(largeOrig, filepath.Join(root, "pkg-08", "large-link.bin")); err != nil {
		t.Fatal(err)
	}
	// Standalone large file (> 256 KiB).
	hugeFile := filepath.Join(root, "pkg-05", "huge.bin")
	if err := os.WriteFile(hugeFile, bytes.Repeat([]byte("HUGE"), 80*1024), 0o644); err != nil {
		t.Fatal(err)
	}

	// Long PAX path (> 260 chars), UTF-8 filename, and long PAX symlink (> 120 chars).
	deepDir := filepath.Join(root,
		"very-long-directory-segment-alpha-01234567890123456789",
		"very-long-directory-segment-beta-01234567890123456789",
		"very-long-directory-segment-gamma-01234567890123456789",
		"very-long-directory-segment-delta-01234567890123456789",
	)
	if err := os.MkdirAll(deepDir, 0o755); err != nil {
		t.Fatal(err)
	}
	utf8File := filepath.Join(deepDir, "café-λ-file.txt")
	if err := os.WriteFile(utf8File, []byte("unicode-pax"), 0o644); err != nil {
		t.Fatal(err)
	}
	longTarget := "/" + string(bytes.Repeat([]byte("symlink-target-segment/"), 6)) + "dest"
	if err := os.Symlink(longTarget, filepath.Join(root, "long-symlink")); err != nil {
		t.Fatal(err)
	}

	// Custom user xattr (kept) and overlay xattr (filtered).
	if err := unix.Setxattr(smallOrig, "user.bomscan.keep", []byte("kept-val"), 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(smallOrig, "user.overlay.private", []byte("ignored"), 0); err != nil {
		t.Fatal(err)
	}

	var ref bytes.Buffer
	if err := writeTar(t.Context(), root, &ref); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(ref.Bytes())

	got, err := Digest(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hex != hex.EncodeToString(want[:]) {
		t.Fatalf("parallel Digest %s != sequential writeTar %x", got.Hex, want)
	}
}

func TestDigestParallelCancellationAndErrors(t *testing.T) {
	// Pre-canceled context returns context.Canceled cleanly.
	root := t.TempDir()
	for i := range 100 {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f-%03d", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Digest(canceledCtx, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Digest err = %v, want context.Canceled", err)
	}

	// Missing root directory and empty root path return errors cleanly (never hashing cwd).
	if _, err := Digest(t.Context(), filepath.Join(root, "does-not-exist")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing root err = %v, want os.ErrNotExist", err)
	}
	if _, err := Digest(t.Context(), ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty root err = %v, want os.ErrNotExist", err)
	}

	// Trailing slash on a directory symlink traverses the symlink target identically to writeTar.
	symParent := t.TempDir()
	symLink := filepath.Join(symParent, "root-link")
	if err := os.Symlink(root, symLink); err != nil {
		t.Fatal(err)
	}
	symRoot := symLink + string(filepath.Separator)
	var symRef bytes.Buffer
	if err := writeTar(t.Context(), symRoot, &symRef); err != nil {
		t.Fatal(err)
	}
	symWant := sha256.Sum256(symRef.Bytes())
	symGot, err := Digest(t.Context(), symRoot)
	if err != nil {
		t.Fatal(err)
	}
	if symGot.Hex != hex.EncodeToString(symWant[:]) {
		t.Fatalf("symlink/ Digest %s != writeTar %x", symGot.Hex, symWant)
	}
	directGot, err := Digest(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if symGot != directGot {
		t.Fatalf("symlink/ Digest %s != direct target Digest %s", symGot, directGot)
	}

	// Unreadable file inside a batch surfaces an error cleanly (skip if running as root).
	if os.Geteuid() != 0 {
		secret := filepath.Join(root, "f-050")
		if err := os.Chmod(secret, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(secret, 0o644) })
		if _, err := Digest(t.Context(), root); err == nil {
			t.Fatal("expected error reading unreadable file")
		}
	}
}

func setupBufferBenchTree(b *testing.B) string {
	b.Helper()
	root := b.TempDir()
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1024) // 16 KiB per file
	for i := range 500 {
		dir := filepath.Join(root, fmt.Sprintf("dir-%02d", i%25))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%04d.dat", i)), payload, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	return root
}

func BenchmarkFilesystemDigest(b *testing.B) {
	root := setupBufferBenchTree(b)
	b.ResetTimer()
	for range b.N {
		if _, err := Digest(context.Background(), root); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkContextPlan(b *testing.B) {
	root := setupBufferBenchTree(b)
	b.ResetTimer()
	for range b.N {
		inputs, err := OpenContext(root, nil)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := inputs.Plan(context.Background(), Sources{Paths: []string{"."}}); err != nil {
			_ = inputs.Close()
			b.Fatal(err)
		}
		if err := inputs.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCopyPlanCopy(b *testing.B) {
	root := setupBufferBenchTree(b)
	inputs, err := OpenContext(root, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer inputs.Close()
	plan, err := inputs.Plan(context.Background(), Sources{Paths: []string{"."}})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		dest := b.TempDir()
		if err := plan.Copy(context.Background(), dest, "/", CopyOptions{UID: -1, GID: -1}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCopyDirect(b *testing.B) {
	root := setupBufferBenchTree(b)
	b.ResetTimer()
	for range b.N {
		dest := b.TempDir()
		if err := Copy(context.Background(), root, dest, Sources{Paths: []string{"."}}, "/", CopyOptions{UID: -1, GID: -1}, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// Model two stages that start from the same base. Only the producer has deps.
func BenchmarkCopyFromSharedBase(b *testing.B) {
	base, top := b.TempDir(), b.TempDir()
	if err := os.Rename(setupBufferBenchTree(b), filepath.Join(top, "deps")); err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"Copy", "CopyFromLayers"} {
		b.Run(mode, func(b *testing.B) {
			for b.Loop() {
				dst := b.TempDir()
				var err error
				if mode == "Copy" {
					err = Copy(b.Context(), top, dst, Sources{Paths: []string{"/deps"}}, "/deps", CopyOptions{UID: -1, GID: -1}, nil)
				} else {
					err = CopyFromLayers(b.Context(), []string{top, base}, []string{base}, dst, []string{"/deps"}, "/deps", -1, -1, false)
				}
				if err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				if err := os.RemoveAll(dst); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
			}
		})
	}
}
