package main

import (
	"archive/tar"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func TestLaterCopyTakesPriorityWithoutChangingFilesystemDigest(t *testing.T) {
	const earlier = "app/node_modules/a/node_modules/db/package.json"
	const later = "app/node_modules/z/node_modules/db/package.json"
	const body = `{"name":"db","version":"1.0.0"}`
	scan := func(opts string, paths ...string) (string, string) {
		t.Helper()
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, name := range paths {
			if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		result, err := process("runtime", opts, b.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		type ref struct {
			ID string `json:"bom-ref"`
		}
		var doc struct {
			Components []ref `json:"components"`
			Metadata   struct {
				Component ref `json:"component"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(result, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Components) != 1 {
			t.Fatalf("expected one deduplicated package, got %d", len(doc.Components))
		}
		return doc.Components[0].ID, doc.Metadata.Component.ID
	}
	want, _ := scan("{}", later)
	before, original := scan("{}", earlier, later)
	got, digest := scan(`{"copied":["`+later+`"]}`, earlier, later)
	if got != want || got == before {
		t.Errorf("first occurrence = %s, want later COPY (%s), earlier install was %s", got, want, before)
	}
	if digest == "" || digest != original {
		t.Errorf("filesystem identity changed from %s to %s", original, digest)
	}
}

func TestScanExecutableMatchesTarArtifact(t *testing.T) {
	payload := []byte("plain executable bytes")
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "bin/demo", Mode: 0o755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	want, err := scanArtifact(buf.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := scanExecutable("bin/demo", payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("scanExecutable output differs from tar scan:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if _, err := scanExecutable("../escape", payload); err == nil {
		t.Fatal("expected invalid path error")
	}
}

func makeSyntheticGoELF(goVer, modLine string, totalSize int) []byte {
	var bi bytes.Buffer
	bi.WriteString("\xff Go buildinf:")
	bi.Write([]byte{8, 2})     // ptrSize=8, flags=2 (inline string)
	bi.Write(make([]byte, 16)) // reserved 16 bytes before inline varints (32-byte header total)
	writeVarStr := func(s string) {
		var tmp [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		bi.Write(tmp[:n])
		bi.WriteString(s)
	}
	writeVarStr(goVer)
	const (
		modStart = "\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6"
		modEnd   = "\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2"
	)
	writeVarStr(modStart + modLine + modEnd)

	shstr := []byte("\x00.go.buildinfo\x00.shstrtab\x00")
	phOff := uint64(64)
	biOff := uint64(128) // 16-byte aligned inside PT_LOAD
	biData := bi.Bytes()
	shstrOff := uint64(totalSize - len(shstr) - 3*64)
	shOff := uint64(totalSize - 3*64)

	out := make([]byte, totalSize)
	copy(out[0:4], elf.ELFMAG)
	out[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	out[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	out[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(out[32:40], phOff)
	binary.LittleEndian.PutUint64(out[40:48], shOff)
	binary.LittleEndian.PutUint16(out[52:54], 64)
	binary.LittleEndian.PutUint16(out[54:56], 56) // phentsize
	binary.LittleEndian.PutUint16(out[56:58], 1)  // phnum
	binary.LittleEndian.PutUint16(out[58:60], 64)
	binary.LittleEndian.PutUint16(out[60:62], 3)
	binary.LittleEndian.PutUint16(out[62:64], 2)

	// PT_LOAD covering [0, totalSize) at vaddr 0x400000
	binary.LittleEndian.PutUint32(out[phOff:phOff+4], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(out[phOff+4:phOff+8], uint32(elf.PF_R|elf.PF_W))
	binary.LittleEndian.PutUint64(out[phOff+8:phOff+16], 0)
	binary.LittleEndian.PutUint64(out[phOff+16:phOff+24], 0x400000)
	binary.LittleEndian.PutUint64(out[phOff+24:phOff+32], 0x400000)
	binary.LittleEndian.PutUint64(out[phOff+32:phOff+40], uint64(totalSize))
	binary.LittleEndian.PutUint64(out[phOff+40:phOff+48], uint64(totalSize))
	binary.LittleEndian.PutUint64(out[phOff+48:phOff+56], 0x1000)

	copy(out[biOff:], biData)
	copy(out[shstrOff:], shstr)

	writeShdr := func(idx int, nameOff uint32, typ elf.SectionType, off, size uint64) {
		base := int(shOff) + idx*64
		binary.LittleEndian.PutUint32(out[base:base+4], nameOff)
		binary.LittleEndian.PutUint32(out[base+4:base+8], uint32(typ))
		binary.LittleEndian.PutUint64(out[base+16:base+24], 0x400000+off)
		binary.LittleEndian.PutUint64(out[base+24:base+32], off)
		binary.LittleEndian.PutUint64(out[base+32:base+40], size)
	}
	writeShdr(0, 0, elf.SHT_NULL, 0, 0)
	writeShdr(1, 1, elf.SHT_PROGBITS, biOff, uint64(len(biData)))
	writeShdr(2, 15, elf.SHT_STRTAB, shstrOff, uint64(len(shstr)))
	return out
}

func TestRuntimeScanMultipleExecutablesAndStreamingLargeELF(t *testing.T) {
	// 18 MiB exceeds the 16 MiB in-memory ELF threshold on js/wasm, exercising streaming ELF inspection.
	smallELF := makeSyntheticGoELF(
		"go1.27.5",
		"path\texample.org/app\nmod\texample.org/app\tv1.0.0\t\ndep\texample.org/shared\tv1.0.0\th1:abc=\ndep\texample.org/only-app\tv0.1.0\th1:def=\n",
		4096,
	)
	largeELF := makeSyntheticGoELF(
		"go1.26.6",
		"path\texample.org/helper\nmod\texample.org/helper\tv2.0.0\t\ndep\texample.org/shared\tv1.0.0\th1:abc=\ndep\texample.org/shared\tv2.0.0\th1:ghi=\ndep\texample.org/only-helper\tv1.2.0\th1:jkl=\n",
		18<<20,
	)
	apkDB := "P:ca-certificates\nV:20261020-r0\nA:x86_64\nL:MPL-2.0\n\n"
	osRelease := "ID=alpine\nVERSION_ID=3.25.0\nPRETTY_NAME=\"Alpine Linux v3.25\"\n"

	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, mode int64, body []byte) {
		t.Helper()
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	add("etc/os-release", 0o644, []byte(osRelease))
	add("lib/apk/db/installed", 0o644, []byte(apkDB))
	add("bin/app", 0o755, smallELF)
	add("usr/local/bin/helper", 0o755, largeELF)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := process("runtime", "{}", buf.Bytes())
	if err != nil {
		t.Fatalf("runtime scan failed: %v", err)
	}
	var doc struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range doc.Components {
		got[c.Name+"@"+c.Version]++
	}
	for _, want := range []string{
		"alpine@3.25.0",
		"ca-certificates@20261020-r0",
		"stdlib@go1.27.5",
		"stdlib@go1.26.6",
		"example.org/app@v1.0.0",
		"example.org/helper@v2.0.0",
		"example.org/only-app@v0.1.0",
		"example.org/only-helper@v1.2.0",
		"example.org/shared@v1.0.0",
		"example.org/shared@v2.0.0",
	} {
		if got[want] != 1 {
			t.Errorf("expected component %s count 1, got %d (all: %v)", want, got[want], got)
		}
	}
}
