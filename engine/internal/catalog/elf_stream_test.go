package catalog

import (
	"archive/tar"
	"bytes"
	"compress/zlib"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

// syntheticGoBuildInfo encodes a valid Go 1.18+ inline .go.buildinfo payload.
func syntheticGoBuildInfo(goVer, modBody string) []byte {
	var out bytes.Buffer
	var hdr [32]byte
	copy(hdr[0:14], goBuildInfoMagic)
	hdr[14] = 8
	hdr[15] = 0x02 // little-endian + inline varint strings
	out.Write(hdr[:])
	writeStr := func(s string) {
		var tmp [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		out.Write(tmp[:n])
		out.WriteString(s)
	}
	writeStr(goVer)
	writeStr(string(goModInfoStartBytes) + modBody + string(goModInfoEndBytes))
	return out.Bytes()
}

type sparseStreamReader struct {
	size   int64
	pos    int64
	chunks []capturedRange // sorted, non-overlapping
}

func (r *sparseStreamReader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	want := len(p)
	if int64(want) > r.size-r.pos {
		want = int(r.size - r.pos)
	}
	clear(p[:want])
	end := r.pos + int64(want)
	for _, c := range r.chunks {
		cEnd := c.off + int64(len(c.data))
		if cEnd <= r.pos {
			continue
		}
		if c.off >= end {
			break
		}
		start := max(r.pos, c.off)
		stop := min(end, cEnd)
		copy(p[start-r.pos:stop-r.pos], c.data[start-c.off:stop-c.off])
	}
	r.pos += int64(want)
	return want, nil
}

// buildLargeELFStream builds a virtual ELF64 stream of arbitrary size (e.g. >160 MiB)
// without allocating the full binary in memory.
func buildLargeELFStream(totalSize, payloadOff int64, secName string, secType elf.SectionType, payload []byte, shdrAtStart bool) *sparseStreamReader {
	const (
		ehdrSize = 64
		phdrSize = 56
		shdrSize = 64
		baseVA   = uint64(0x400000)
	)
	shstrtab := []byte("\x00" + secName + "\x00.shstrtab\x00")
	shstrNameOff := uint32(1 + len(secName) + 1)

	phoff := uint64(ehdrSize)
	var shoff, shstrOff uint64
	if shdrAtStart {
		shoff = uint64(ehdrSize + phdrSize)
		shstrOff = uint64(totalSize - int64(len(shstrtab)) - 64)
	} else {
		shstrOff = uint64(totalSize - 4096)
		shoff = uint64(totalSize - 4096 + 512)
	}

	ehdr := make([]byte, ehdrSize)
	le := binary.LittleEndian
	copy(ehdr[0:4], "\x7fELF")
	ehdr[4] = byte(elf.ELFCLASS64)
	ehdr[5] = byte(elf.ELFDATA2LSB)
	ehdr[6] = byte(elf.EV_CURRENT)
	le.PutUint16(ehdr[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(ehdr[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(ehdr[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(ehdr[32:40], phoff)
	le.PutUint64(ehdr[40:48], shoff)
	le.PutUint16(ehdr[52:54], ehdrSize)
	le.PutUint16(ehdr[54:56], phdrSize)
	le.PutUint16(ehdr[56:58], 1) // phnum
	le.PutUint16(ehdr[58:60], shdrSize)
	le.PutUint16(ehdr[60:62], 3) // NULL, secName, .shstrtab
	le.PutUint16(ehdr[62:64], 2) // shstrndx

	phdr := make([]byte, phdrSize)
	le.PutUint32(phdr[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(phdr[4:8], uint32(elf.PF_R|elf.PF_W))
	le.PutUint64(phdr[8:16], uint64(payloadOff))
	le.PutUint64(phdr[16:24], baseVA+uint64(payloadOff))
	le.PutUint64(phdr[24:32], baseVA+uint64(payloadOff))
	le.PutUint64(phdr[32:40], uint64(len(payload)))
	le.PutUint64(phdr[40:48], uint64(len(payload)))
	le.PutUint64(phdr[48:56], 0x1000)

	shdrs := make([]byte, 3*shdrSize)
	writeShdr := func(idx int, nameOff uint32, stype elf.SectionType, addr, off, sz uint64) {
		s := shdrs[idx*shdrSize:]
		le.PutUint32(s[0:4], nameOff)
		le.PutUint32(s[4:8], uint32(stype))
		le.PutUint64(s[16:24], addr)
		le.PutUint64(s[24:32], off)
		le.PutUint64(s[32:40], sz)
		le.PutUint64(s[48:56], 16)
	}
	writeShdr(1, 1, secType, baseVA+uint64(payloadOff), uint64(payloadOff), uint64(len(payload)))
	writeShdr(2, shstrNameOff, elf.SHT_STRTAB, 0, shstrOff, uint64(len(shstrtab)))

	chunks := []capturedRange{
		{off: 0, data: ehdr},
		{off: int64(phoff), data: phdr},
		{off: int64(shoff), data: shdrs},
		{off: payloadOff, data: payload},
		{off: int64(shstrOff), data: shstrtab},
	}
	// Sort chunks by offset for sequential streaming.
	for i := 1; i < len(chunks); i++ {
		for j := i; j > 0 && chunks[j].off < chunks[j-1].off; j-- {
			chunks[j], chunks[j-1] = chunks[j-1], chunks[j]
		}
	}
	return &sparseStreamReader{size: totalSize, chunks: chunks}
}

func TestInspectELFStreamMatchesRealBinaries(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	paths := []struct {
		name string
		path string
	}{{"self", exe}}
	for _, bin := range []string{"node", "bun"} {
		if p, err := exec.LookPath(bin); err == nil {
			paths = append(paths, struct{ name, path string }{bin, p})
		}
	}
	for _, tc := range paths {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			want := inspectELF("/usr/local/bin/"+tc.name, f, info.Size(), true)
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			got, err := inspectELFStream(t.Context(), "/usr/local/bin/"+tc.name, f, info.Size(), true)
			if err != nil {
				t.Fatalf("inspectELFStream(%s): %v", tc.name, err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("inspectELFStream(%s) mismatch:\n got=%+v\nwant=%+v", tc.name, got, want)
			}
			if len(got) == 0 {
				t.Fatalf("expected non-empty findings for real binary %s", tc.name)
			}
		})
	}
}

func TestScanLayerTarStreamsOversizedGoELFOver160MiB(t *testing.T) {
	// Regression test: browser streaming ELF inspection must scan Go binaries
	// exceeding the old 160 MiB full-buffer cap without buffering the whole file.
	prev := streamLargeELF
	streamLargeELF = true
	t.Cleanup(func() { streamLargeELF = prev })

	const totalSize = 172 << 20 // 172 MiB (> 160 MiB)
	modBody := "path\texample.com/huge\nmod\texample.com/huge\tv1.2.3\t\ndep\texample.com/dep\tv0.9.0\th1:abc=\n"
	payload := syntheticGoBuildInfo("go1.27.5", modBody)

	for _, tc := range []struct {
		name        string
		payloadOff  int64
		shdrAtStart bool
	}{
		{"internal-linker-layout", 165 << 20, true},
		{"external-linker-layout", 165 << 20, false},
		{"chunk-boundary-straddle", (streamELFChunkBytes + 64 - 5) &^ 15, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			elfReader := buildLargeELFStream(totalSize, tc.payloadOff, ".go.buildinfo", elf.SHT_PROGBITS, payload, tc.shdrAtStart)
			var header bytes.Buffer
			tw := tar.NewWriter(&header)
			if err := tw.WriteHeader(&tar.Header{Name: "bin/huge", Mode: 0o755, Size: totalSize}); err != nil {
				t.Fatal(err)
			}
			// tar pads file contents to a 512-byte boundary, followed by 1024 zero trailer bytes.
			pad := (512 - (totalSize % 512)) % 512
			tarStream := io.MultiReader(&header, elfReader, bytes.NewReader(make([]byte, pad+1024)))

			layer, err := ScanLayerTar(t.Context(), tarStream)
			if err != nil {
				t.Fatalf("ScanLayerTar(%s): %v", tc.name, err)
			}
			var got []string
			for _, f := range layer.Findings {
				got = append(got, f.Name+"@"+f.Version)
			}
			want := []string{"stdlib@go1.27.5", "example.com/huge@v1.2.3", "example.com/dep@v0.9.0"}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("findings = %v, want %v", got, want)
			}
		})
	}
}

func TestInspectELFStreamRustAuditable(t *testing.T) {
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := io.WriteString(zw, `{"packages":[{"name":"serde","version":"1.0.219"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	const totalSize = 20 << 20
	r := buildLargeELFStream(totalSize, 10<<20, ".dep-v0", elf.SHT_PROGBITS, zbuf.Bytes(), true)
	findings, err := inspectELFStream(t.Context(), "/bin/rustapp", r, totalSize, true)
	if err != nil {
		t.Fatalf("inspectELFStream rust: %v", err)
	}
	if len(findings) != 1 || findings[0].Name != "serde" || findings[0].Version != "1.0.219" {
		t.Fatalf("got %+v, want serde@1.0.219", findings)
	}
}

func TestInspectELFStreamFailsClosedOnUnsupportedOversizedFormats(t *testing.T) {
	const totalSize = 20 << 20

	t.Run("pre-go118-pointer-buildinfo", func(t *testing.T) {
		var hdr [64]byte
		copy(hdr[0:14], goBuildInfoMagic)
		hdr[14] = 8
		hdr[15] = 0x00 // pointer-based (< Go 1.18)
		r := buildLargeELFStream(totalSize, 10<<20, ".go.buildinfo", elf.SHT_PROGBITS, hdr[:], false)
		if _, err := inspectELFStream(t.Context(), "/bin/oldgo", r, totalSize, true); err == nil {
			t.Fatal("expected error for oversized pre-Go-1.18 pointer buildinfo")
		}
	})

	t.Run("dotnet-single-file-bundle", func(t *testing.T) {
		payload := append(make([]byte, 16), dotnetBundleSig...)
		r := buildLargeELFStream(totalSize, 10<<20, ".rodata", elf.SHT_PROGBITS, payload, false)
		if _, err := inspectELFStream(t.Context(), "/bin/dotnetapp", r, totalSize, true); err == nil || !strings.Contains(err.Error(), ".NET single-file") {
			t.Fatalf("expected .NET fail-closed error, got %v", err)
		}
	})

	t.Run("truncated-stream", func(t *testing.T) {
		modBody := "path\texample.com/t\nmod\texample.com/t\tv1.0.0\t\n"
		r := buildLargeELFStream(totalSize, 10<<20, ".go.buildinfo", elf.SHT_PROGBITS, syntheticGoBuildInfo("go1.27.5", modBody), true)
		if _, err := inspectELFStream(t.Context(), "/bin/trunc", io.LimitReader(r, 1<<20), totalSize, true); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
		}
	})

	t.Run("context-cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		r := buildLargeELFStream(totalSize, 10<<20, ".go.buildinfo", elf.SHT_PROGBITS, syntheticGoBuildInfo("go1.27.5", ""), true)
		if _, err := inspectELFStream(ctx, "/bin/cancel", r, totalSize, true); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func TestInspectELFStreamFDOPackageNote(t *testing.T) {
	payload := `{"type":"deb","name":"demo","version":"1.2.3-1","os":"debian","osVersion":"13"}`
	var note bytes.Buffer
	le := binary.LittleEndian
	nameBytes := []byte("FDO\x00")
	descBytes := append([]byte(payload), 0)
	var hdr [12]byte
	le.PutUint32(hdr[0:4], uint32(len(nameBytes)))
	le.PutUint32(hdr[4:8], uint32(len(descBytes)))
	le.PutUint32(hdr[8:12], 0xcafe1a7e)
	note.Write(hdr[:])
	note.Write(nameBytes)
	note.Write(descBytes)
	for note.Len()%4 != 0 {
		note.WriteByte(0)
	}
	const totalSize = 20 << 20
	r := buildLargeELFStream(totalSize, 10<<20, ".note.package", elf.SHT_NOTE, note.Bytes(), true)
	findings, err := inspectELFStream(t.Context(), "/usr/bin/demo", r, totalSize, true)
	if err != nil {
		t.Fatalf("inspectELFStream FDO note: %v", err)
	}
	if len(findings) != 1 || findings[0].Name != "demo" || findings[0].Version != "1.2.3-1" || findings[0].Ecosystem != "deb" {
		t.Fatalf("got %+v, want deb demo@1.2.3-1", findings)
	}
}
