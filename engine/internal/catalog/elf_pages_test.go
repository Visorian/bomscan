package catalog

import (
	"archive/tar"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// A Go note in the header and an FDO package note straddling a page.
// A longer section forces the parser to read outside the retained pages.
func localELFLayer(t *testing.T, noteSize int) fileLayer {
	t.Helper()
	const off = (256 << 10) - 4
	buf := make([]byte, maxInMemELFBytes+1)
	encode := func(offset int, v any) {
		if _, err := binary.Encode(buf[offset:], binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	encode(0, elf.Header64{Ident: [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64, Shoff: 64, Shnum: 3, Shentsize: 64})
	encode(128, elf.Section64{Type: uint32(elf.SHT_NOTE), Off: 512, Size: 16})
	encode(192, elf.Section64{Type: uint32(elf.SHT_NOTE), Off: off, Size: uint64(noteSize)})
	encode(512, [3]uint32{4, 0, 4})
	copy(buf[524:], "Go")
	const pkg = `{"name":"demo","version":"1"}`
	encode(off, [3]uint32{4, uint32(len(pkg)), 0xcafe1a7e})
	copy(buf[off+12:], "FDO\x00"+pkg)
	path := filepath.Join(t.TempDir(), "layer.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{Name: "bin/demo", Size: int64(len(buf)), Mode: 0755}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(buf); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return fileLayer{Layer: static.NewLayer(nil, types.OCIUncompressedLayer), path: path}
}

func TestLocalELFMetadataWithoutSpooling(t *testing.T) {
	layer := localELFLayer(t, 64)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	got, err := ScanOCILayer(t.Context(), layer)
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Name != "demo" {
		t.Fatalf("metadata scan: %v, %v", got, err)
	}
}

func TestLocalELFMetadataMiss(t *testing.T) {
	layer := localELFLayer(t, 3*elfPageSize)
	if _, err := scanOCILayer(t.Context(), layer, true); err != errELFPageMiss {
		t.Fatalf("read outside retained pages: %v", err)
	}
	got, err := ScanOCILayer(t.Context(), layer)
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Name != "demo" {
		t.Fatalf("replayed scan: %v, %v", got, err)
	}
}

func TestELFPagesReadErrors(t *testing.T) {
	p := elfPages{blocks: make(map[int64][]byte)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.readRest(ctx, bytes.NewReader(nil), 2*elfPageSize); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := p.readRest(t.Context(), bytes.NewReader([]byte{1}), 2*elfPageSize); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}
