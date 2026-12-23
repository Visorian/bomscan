package rootfs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"golang.org/x/sys/unix"
)

type countingGzipLayer struct {
	gz     []byte
	digest v1.Hash
	diffID v1.Hash
	opens  *atomic.Int64
}

func (l *countingGzipLayer) Digest() (v1.Hash, error) { return l.digest, nil }
func (l *countingGzipLayer) DiffID() (v1.Hash, error) { return l.diffID, nil }
func (l *countingGzipLayer) Compressed() (io.ReadCloser, error) {
	if l.opens != nil {
		l.opens.Add(1)
	}
	return io.NopCloser(bytes.NewReader(l.gz)), nil
}
func (l *countingGzipLayer) Uncompressed() (io.ReadCloser, error) {
	if l.opens != nil {
		l.opens.Add(1)
	}
	return gzip.NewReader(bytes.NewReader(l.gz))
}
func (l *countingGzipLayer) Size() (int64, error)                { return int64(len(l.gz)), nil }
func (l *countingGzipLayer) MediaType() (types.MediaType, error) { return types.OCILayer, nil }

func makeCountingGzipLayer(tb testing.TB, opens *atomic.Int64, rawTar []byte) v1.Layer {
	tb.Helper()
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(rawTar); err != nil {
		tb.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		tb.Fatal(err)
	}
	gzBytes := gz.Bytes()
	diffSum := sha256.Sum256(rawTar)
	gzSum := sha256.Sum256(gzBytes)
	return &countingGzipLayer{
		gz:     gzBytes,
		digest: v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(gzSum[:])},
		diffID: v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(diffSum[:])},
		opens:  opens,
	}
}

func gzipTarLayer(tb testing.TB, opens *atomic.Int64, entries ...tarEntry) v1.Layer {
	tb.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, entry := range entries {
		kind := entry.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{
			Name:     entry.name,
			Typeflag: kind,
			Linkname: entry.link,
			Mode:     0o755,
			Uid:      os.Getuid(),
			Gid:      os.Getgid(),
		}
		if kind == tar.TypeReg {
			h.Size = int64(len(entry.data))
		}
		if err := tw.WriteHeader(h); err != nil {
			tb.Fatal(err)
		}
		if _, err := io.WriteString(tw, entry.data); err != nil {
			tb.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	return makeCountingGzipLayer(tb, opens, raw.Bytes())
}

func makePayload(seed, size int) string {
	buf := make([]byte, size)
	state := uint32(seed*2654435761 + 1)
	for i := range buf {
		state = state*1664525 + 1013904223
		// Mix compressible and pseudo-random bytes to resemble ELF/JS layers.
		if i%4 == 0 {
			buf[i] = byte(state >> 24)
		} else {
			buf[i] = byte('a' + ((state >> 16) % 26))
		}
	}
	return string(buf)
}

func buildCompressedMultiLayerImage(tb testing.TB) (v1.Image, []*atomic.Int64) {
	tb.Helper()
	opens := []*atomic.Int64{new(atomic.Int64), new(atomic.Int64), new(atomic.Int64)}

	layer0Entries := make([]tarEntry, 0, 260)
	for i := range 250 {
		layer0Entries = append(layer0Entries, tarEntry{
			name: fmt.Sprintf("usr/lib/pkg-%02d/lib-%03d.bin", i%25, i),
			data: makePayload(i, 64*1024),
		})
	}
	layer0Entries = append(layer0Entries,
		tarEntry{name: "etc/removed.conf", data: "old-config"},
		tarEntry{name: "var/cache/stale", data: "stale-data"},
	)

	layer1Entries := make([]tarEntry, 0, 85)
	for i := range 80 {
		layer1Entries = append(layer1Entries, tarEntry{
			name: fmt.Sprintf("opt/runtime/mod-%03d.js", i),
			data: makePayload(1000+i, 48*1024),
		})
	}
	layer1Entries = append(layer1Entries,
		tarEntry{name: "etc/.wh.removed.conf"},
		tarEntry{name: "etc/removed.conf", data: "new-config"},
	)

	layer2Entries := make([]tarEntry, 0, 45)
	for i := range 40 {
		layer2Entries = append(layer2Entries, tarEntry{
			name: fmt.Sprintf("app/chunk-%03d.js", i),
			data: makePayload(2000+i, 32*1024),
		})
	}
	layer2Entries = append(layer2Entries,
		tarEntry{name: "var/cache/.wh..wh..opq"},
		tarEntry{name: "var/cache/fresh", data: "fresh-data"},
	)

	img, err := mutate.AppendLayers(empty.Image,
		gzipTarLayer(tb, opens[0], layer0Entries...),
		gzipTarLayer(tb, opens[1], layer1Entries...),
		gzipTarLayer(tb, opens[2], layer2Entries...),
	)
	if err != nil {
		tb.Fatal(err)
	}
	return img, opens
}

func gzipTarHeadersLayer(tb testing.TB, opens *atomic.Int64, entries []struct {
	header *tar.Header
	data   string
}) v1.Layer {
	tb.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, entry := range entries {
		h := *entry.header
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(entry.data))
		}
		if h.Mode == 0 {
			h.Mode = 0o755
		}
		h.Uid = os.Getuid()
		h.Gid = os.Getgid()
		if err := tw.WriteHeader(&h); err != nil {
			tb.Fatal(err)
		}
		if _, err := io.WriteString(tw, entry.data); err != nil {
			tb.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	return makeCountingGzipLayer(tb, opens, raw.Bytes())
}

func TestUnpackSinglePassLayerZeroAndWhiteoutSemantics(t *testing.T) {
	t.Run("empty destination opens every layer once", func(t *testing.T) {
		img, opens := buildCompressedMultiLayerImage(t)
		dir := filepath.Join(t.TempDir(), "root")
		if err := Unpack(context.Background(), dir, img); err != nil {
			t.Fatal(err)
		}
		if got := opens[0].Load(); got != 1 {
			t.Fatalf("layer 0 opens on empty destination = %d, want 1", got)
		}
		if got := opens[1].Load(); got != 1 {
			t.Fatalf("layer 1 opens = %d, want 1", got)
		}
		if got := opens[2].Load(); got != 1 {
			t.Fatalf("layer 2 opens = %d, want 1", got)
		}
		got, err := os.ReadFile(filepath.Join(dir, "etc/removed.conf"))
		if err != nil || string(got) != "new-config" {
			t.Fatalf("etc/removed.conf = %q, %v; want new-config", got, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "var/cache/stale")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("opaque whiteout did not remove lower file: %v", err)
		}
		got, err = os.ReadFile(filepath.Join(dir, "var/cache/fresh"))
		if err != nil || string(got) != "fresh-data" {
			t.Fatalf("var/cache/fresh = %q, %v; want fresh-data", got, err)
		}
	})

	t.Run("populated destination uses single-pass staged layer 0 and applies whiteouts", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "preexisting"), []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		var opens atomic.Int64
		img, err := mutate.AppendLayers(empty.Image, gzipTarLayer(t, &opens,
			tarEntry{name: "preexisting", data: "fresh"},
			tarEntry{name: ".wh.preexisting"},
		))
		if err != nil {
			t.Fatal(err)
		}
		if err := Unpack(context.Background(), dir, img); err != nil {
			t.Fatal(err)
		}
		if got := opens.Load(); got != 1 {
			t.Fatalf("populated destination layer 0 opens = %d, want 1", got)
		}
		got, err := os.ReadFile(filepath.Join(dir, "preexisting"))
		if err != nil || string(got) != "fresh" {
			t.Fatalf("preexisting = %q, %v; want fresh", got, err)
		}
	})

	t.Run("layer 0 validates markers and omits them without deleting same-layer files", func(t *testing.T) {
		var opens atomic.Int64
		img, err := mutate.AppendLayers(empty.Image, gzipTarLayer(t, &opens,
			tarEntry{name: "dir/kept", data: "same-layer"},
			tarEntry{name: "dir/.wh..wh..opq"},
			tarEntry{name: "file", data: "retained"},
			tarEntry{name: ".wh.file"},
			tarEntry{name: ".wh.early"},
			tarEntry{name: "early", data: "early-marker"},
		))
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "root")
		if err := Unpack(context.Background(), dir, img); err != nil {
			t.Fatal(err)
		}
		if got := opens.Load(); got != 1 {
			t.Fatalf("layer 0 opens = %d, want 1", got)
		}
		for name, want := range map[string]string{
			"dir/kept": "same-layer", "file": "retained", "early": "early-marker",
		} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != want {
				t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
			}
		}
		for _, marker := range []string{"dir/.wh..wh..opq", ".wh.file", ".wh.early"} {
			if _, err := os.Lstat(filepath.Join(dir, marker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("whiteout marker %s materialized: %v", marker, err)
			}
		}
		for _, bad := range []string{".wh.", ".wh..", ".wh..."} {
			badImg, err := mutate.AppendLayers(empty.Image, gzipTarLayer(t, nil, tarEntry{name: bad}))
			if err != nil {
				t.Fatal(err)
			}
			err = Unpack(context.Background(), filepath.Join(t.TempDir(), "bad"), badImg)
			if err == nil || !strings.Contains(err.Error(), "invalid whiteout") {
				t.Fatalf("expected invalid whiteout error for %q, got: %v", bad, err)
			}
		}

		// Same-layer symlink loop before a whiteout marker under that name must not fail
		// on an empty root (matching two-pass empty-root behavior regardless of tar order).
		var loopOpens atomic.Int64
		loopImg, err := mutate.AppendLayers(empty.Image, gzipTarLayer(t, &loopOpens,
			tarEntry{name: "alias", kind: tar.TypeSymlink, link: "alias"},
			tarEntry{name: "alias/.wh.old"},
		))
		if err != nil {
			t.Fatal(err)
		}
		loopDir := filepath.Join(t.TempDir(), "loop-root")
		if err := Unpack(context.Background(), loopDir, loopImg); err != nil {
			t.Fatalf("layer 0 whiteout after same-layer symlink loop should succeed: %v", err)
		}
		if got := loopOpens.Load(); got != 1 {
			t.Fatalf("layer 0 symlink-loop opens = %d, want 1", got)
		}
		if target, err := os.Readlink(filepath.Join(loopDir, "alias")); err != nil || target != "alias" {
			t.Fatalf("alias symlink = %q, %v; want alias", target, err)
		}
		badLoopImg, err := mutate.AppendLayers(empty.Image, gzipTarLayer(t, nil,
			tarEntry{name: "alias", kind: tar.TypeSymlink, link: "alias"},
			tarEntry{name: "alias/.wh..."},
		))
		if err != nil {
			t.Fatal(err)
		}
		if err := Unpack(context.Background(), filepath.Join(t.TempDir(), "bad-loop"), badLoopImg); err == nil || !strings.Contains(err.Error(), "invalid whiteout") {
			t.Fatalf("expected invalid whiteout error under same-layer symlink loop, got: %v", err)
		}
	})

	t.Run("late whiteout removes lower-layer symlink before earlier same-layer entry writes under that name", func(t *testing.T) {
		layer0 := gzipTarLayer(t, nil,
			tarEntry{name: "real/inside", data: "lower"},
			tarEntry{name: "link", kind: tar.TypeSymlink, link: "/real"},
		)
		// link/child appears BEFORE .wh.link in layer 1. Whiteout must remove the lower
		// symlink first so link/child creates a real directory link/ rather than writing into real/.
		layer1 := gzipTarLayer(t, nil,
			tarEntry{name: "link/child", data: "new-dir-file"},
			tarEntry{name: ".wh.link"},
		)
		img, err := mutate.AppendLayers(empty.Image, layer0, layer1)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "root")
		if err := Unpack(context.Background(), dir, img); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(filepath.Join(dir, "link"))
		if err != nil || !info.IsDir() {
			t.Fatalf("link should be a real directory after late whiteout, got info=%v err=%v", info, err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "link/child"))
		if err != nil || string(got) != "new-dir-file" {
			t.Fatalf("link/child = %q, %v; want new-dir-file", got, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "real/child")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("earlier same-layer entry erroneously followed whited-out lower symlink into real/child: %v", err)
		}
	})

	t.Run("type replacements and xattrs preserved while private overlay xattrs rejected", func(t *testing.T) {
		layer0 := gzipTarLayer(t, nil,
			tarEntry{name: "dir-to-file/nested", data: "old"},
			tarEntry{name: "file-to-dir", data: "old-file"},
			tarEntry{name: "sym-to-file", kind: tar.TypeSymlink, link: "/elsewhere"},
			tarEntry{name: "file-to-sym", data: "old-reg"},
		)
		layer1 := gzipTarLayer(t, nil,
			tarEntry{name: "dir-to-file", data: "now-file"},
			tarEntry{name: "file-to-dir", kind: tar.TypeDir},
			tarEntry{name: "file-to-dir/child", data: "inside-dir"},
			tarEntry{name: "sym-to-file", data: "now-regular"},
			tarEntry{name: "file-to-sym", kind: tar.TypeSymlink, link: "/target"},
		)
		img, err := mutate.AppendLayers(empty.Image, layer0, layer1)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "root")
		if err := Unpack(context.Background(), dir, img); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "dir-to-file")); err != nil || string(got) != "now-file" {
			t.Fatalf("dir-to-file = %q, %v", got, err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "file-to-dir/child")); err != nil || string(got) != "inside-dir" {
			t.Fatalf("file-to-dir/child = %q, %v", got, err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "sym-to-file")); err != nil || string(got) != "now-regular" {
			t.Fatalf("sym-to-file = %q, %v", got, err)
		}
		if link, err := os.Readlink(filepath.Join(dir, "file-to-sym")); err != nil || link != "/target" {
			t.Fatalf("file-to-sym = %q, %v", link, err)
		}

		// Verify xattr rejection for private overlay attributes in layer 0 single pass.
		badXattrLayer := gzipTarHeadersLayer(t, nil, []struct {
			header *tar.Header
			data   string
		}{{
			header: &tar.Header{
				Name:   "bad",
				Format: tar.FormatPAX,
				Xattrs: map[string]string{"user.overlay.opaque": "y"},
			},
			data: "x",
		}})
		badImg, err := mutate.AppendLayers(empty.Image, badXattrLayer)
		if err != nil {
			t.Fatal(err)
		}
		if err := Unpack(context.Background(), filepath.Join(t.TempDir(), "badx"), badImg); err == nil || !strings.Contains(err.Error(), "private overlay attribute") {
			t.Fatalf("expected private overlay xattr rejection, got: %v", err)
		}

		// Probe whether temp dir supports user.* xattrs and verify restoration when supported.
		probeDir := t.TempDir()
		probeFile := filepath.Join(probeDir, "probe")
		if err := os.WriteFile(probeFile, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setxattr(probeFile, "user.bomscan.test", []byte("ok"), 0); err == nil {
			xattrLayer := gzipTarHeadersLayer(t, nil, []struct {
				header *tar.Header
				data   string
			}{{
				header: &tar.Header{
					Name:   "with-xattr",
					Format: tar.FormatPAX,
					Xattrs: map[string]string{"user.bomscan.test": "preserved"},
				},
				data: "payload",
			}})
			xattrImg, err := mutate.AppendLayers(empty.Image, xattrLayer)
			if err != nil {
				t.Fatal(err)
			}
			xattrRoot := filepath.Join(t.TempDir(), "xroot")
			if err := Unpack(context.Background(), xattrRoot, xattrImg); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 32)
			n, err := unix.Getxattr(filepath.Join(xattrRoot, "with-xattr"), "user.bomscan.test", buf)
			if err != nil || string(buf[:n]) != "preserved" {
				t.Fatalf("xattr = %q, %v; want preserved", string(buf[:n]), err)
			}
		}
	})
}

func BenchmarkUnpackCompressedMultiLayer(b *testing.B) {
	img, _ := buildCompressedMultiLayerImage(b)
	b.ResetTimer()
	for range b.N {
		dir := filepath.Join(b.TempDir(), "root")
		if err := Unpack(context.Background(), dir, img); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnpackTwoPassBaseline(b *testing.B) {
	img, _ := buildCompressedMultiLayerImage(b)
	layers, err := img.Layers()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		dir := filepath.Join(b.TempDir(), "root")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		f, err := Open(dir)
		if err != nil {
			b.Fatal(err)
		}
		for _, layer := range layers {
			if err := applyLayer(context.Background(), f, layer.Uncompressed); err != nil {
				_ = f.Close()
				b.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUnpackSkipsDevices(t *testing.T) {
	layer := func(name string) v1.Layer {
		return gzipTarLayer(t, new(atomic.Int64),
			tarEntry{name: "dev/console", kind: tar.TypeChar},
			tarEntry{name: "dev/loop0", kind: tar.TypeBlock},
			tarEntry{name: name, data: name})
	}
	// The first layer is written directly, later ones are staged.
	image, err := mutate.AppendLayers(empty.Image, layer("first"), layer("second"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := Unpack(t.Context(), root, image); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		if data, err := os.ReadFile(filepath.Join(root, name)); err != nil || string(data) != name {
			t.Errorf("%s = %q, %v", name, data, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "dev/console")); !os.IsNotExist(err) {
		t.Errorf("device was not skipped: %v", err)
	}
}

func TestCopyUnpacksArchives(t *testing.T) {
	bzip2, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWXDsF8MAACxbgMmAQABFgAAEayWeAAgYIABUUaAABpo0EkKNNB6gAE0Pkd2CC/prjLCtEDA2LidhEuiYKuREgifhAx5rpEfjUdkp+LuSKcKEg4dgvhg=")
	if err != nil {
		t.Fatal(err)
	}
	var unusual bytes.Buffer
	archive := tar.NewWriter(&unusual)
	for _, header := range []tar.Header{
		{Name: "/absolute", Typeflag: tar.TypeReg, Mode: 0o644, PAXRecords: map[string]string{"SCHILY.xattr.security.selinux": "system_u:object_r:etc_t:s0"}},
		{Name: "/hardlink", Typeflag: tar.TypeLink, Linkname: "/absolute"},
		{Name: "../above", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "pipe", Typeflag: tar.TypeFifo, Mode: 0o644},
	} {
		if err := archive.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	source, dest := t.TempDir(), t.TempDir()
	for name, data := range map[string][]byte{
		"archive": bzip2, "unusual": unusual.Bytes(), "packed": []byte("\xfd7zXZ\x00"),
		"text": []byte("BZh is only a prefix"), "gzip": []byte("\x1f\x8b is only a prefix"), "empty": nil,
	} {
		if err := os.WriteFile(filepath.Join(source, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	opts := CopyOptions{UID: os.Getuid(), GID: os.Getgid(), Unpack: true, Chown: true}
	if err := Copy(t.Context(), source, dest, Sources{Paths: []string{"archive", "unusual", "text", "gzip", "empty"}}, "/new/", opts, nil); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"file": "content", "absolute": "", "hardlink": "", "above": "",
		"text": "BZh is only a prefix", "gzip": "\x1f\x8b is only a prefix", "empty": "",
	} {
		if data, err := os.ReadFile(filepath.Join(dest, "new", name)); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v, want %q", name, data, err, want)
		}
	}
	// A changed archive must not end up in the cache under the planned digest.
	if err := unpackChecked(t, source, dest, opts, &inputStamp{digest: "planned"}); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("changed archive: %v", err)
	}
	// Copying the archive as it is would silently lose its files.
	if err := Copy(t.Context(), source, dest, Sources{Paths: []string{"packed"}}, "/", opts, nil); err == nil || !strings.Contains(err.Error(), "xz") {
		t.Errorf("xz archive: %v", err)
	}
}

func unpackChecked(t *testing.T, source, dest string, opts CopyOptions, check *inputStamp) error {
	t.Helper()
	from, err := Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	to, err := Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer to.Close()
	_, err = unpackArchive(t.Context(), from, to, entry{name: "archive", check: check}, "/changed", opts)
	return err
}
