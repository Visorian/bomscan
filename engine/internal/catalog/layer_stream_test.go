package catalog

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestScanOCILayerGzipMembers(t *testing.T) {
	const pkg = `{"name":"demo","version":"1.0.0"}`
	var layer bytes.Buffer
	gz := gzip.NewWriter(&layer)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "node_modules/demo/package.json", Size: int64(len(pkg))}); err != nil {
		t.Fatal(err)
	}
	// A member boundary can occur anywhere in the tar stream.
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	gz.Reset(&layer)
	if _, err := io.WriteString(tw, pkg); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	data := layer.Bytes()
	got, err := ScanOCILayer(t.Context(), &testLayer{gz: data})
	if err != nil || len(got.Findings) != 1 || got.Findings[0].BuildPURL(nil) != "pkg:npm/demo@1.0.0" {
		t.Fatalf("split gzip layer: %v, %v", got, err)
	}

	// Both errors occur after the last tar entry. Neither can yield a summary.
	badCRC := bytes.Clone(data)
	badCRC[len(data)-8] ^= 1
	for name, broken := range map[string][]byte{"checksum": badCRC, "truncated": data[:len(data)-1]} {
		if got, err := ScanOCILayer(t.Context(), &testLayer{gz: broken}); err == nil || got != nil {
			t.Errorf("%s: accepted an invalid layer", name)
		}
	}
}

type cancelDuringELF struct {
	v1.Layer
	data   *bytes.Reader
	cancel context.CancelFunc
}

func (l *cancelDuringELF) Compressed() (io.ReadCloser, error) { return io.NopCloser(l), nil }

func (l *cancelDuringELF) Read(p []byte) (int, error) {
	if int64(l.data.Len()) < l.data.Size() {
		l.cancel()
	}
	return l.data.Read(p)
}

func TestScanOCILayerCancelsDuringLargeELF(t *testing.T) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	if err := tw.WriteHeader(&tar.Header{Name: "bin/demo", Mode: 0755, Size: maxInMemELFBytes + 1}); err != nil {
		t.Fatal(err)
	}
	raw.WriteString("\x7fELF")
	raw.Write(make([]byte, 2<<20))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	layer := &cancelDuringELF{static.NewLayer(raw.Bytes(), types.OCIUncompressedLayer), bytes.NewReader(raw.Bytes()), cancel}
	// Cancel after reading the header. Scanning must stop before the truncated tail.
	if got, err := ScanOCILayer(ctx, layer); !errors.Is(err, context.Canceled) || got != nil || layer.data.Len() == 0 {
		t.Fatalf("scan returned %v with %d bytes left", err, layer.data.Len())
	}
}

func TestSpoolELF(t *testing.T) {
	// Use a non-aligned pattern so the two buffers contain different bytes.
	data := bytes.Repeat([]byte("binary contents"), 100001)
	size := int64(len(data))
	var out bytes.Buffer
	if err := spoolELF(t.Context(), &out, bytes.NewReader(data), size); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("spooled bytes differ from the executable")
	}
	if err := spoolELF(t.Context(), io.Discard, bytes.NewReader(data), size+1); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated executable: %v", err)
	}
	r, w := io.Pipe()
	defer w.Close()
	_ = r.Close()
	if err := spoolELF(t.Context(), w, bytes.NewReader(data), size); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure: %v", err)
	}
}

func TestOversizedMapRemovedByOverlay(t *testing.T) {
	base := &LayerSummary{Bundles: map[string]*bundle.Artifact{"app/main.js.map": {OversizedMap: true}}}
	top := &LayerSummary{Whiteouts: []string{"/app/main.js.map"}}
	if _, _, err := Compose([]*LayerSummary{top, base}, ComposeOptions{}); err != nil {
		t.Fatalf("hidden map blocked the scan: %v", err)
	}
	if _, _, err := Compose([]*LayerSummary{base}, ComposeOptions{}); err == nil {
		t.Fatal("expected an error for a visible oversized map")
	}
}
