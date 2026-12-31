package catalog

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"slices"
	"testing"
)

func auditableELF(t *testing.T, audit string) string {
	t.Helper()
	const names = "\x00.shstrtab\x00.dep-v0\x00"
	var section bytes.Buffer
	zw := zlib.NewWriter(&section)
	if _, err := zw.Write([]byte(audit)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	const namesAt = 64 + 3*64
	var out bytes.Buffer
	for _, v := range []any{
		elf.Header64{Ident: [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64, Shoff: 64, Shentsize: 64, Shnum: 3, Shstrndx: 1},
		elf.Section64{},
		elf.Section64{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: namesAt, Size: uint64(len(names))},
		elf.Section64{Name: 11, Type: uint32(elf.SHT_PROGBITS), Off: namesAt + uint64(len(names)), Size: uint64(section.Len())},
		[]byte(names),
		section.Bytes(),
	} {
		if err := binary.Write(&out, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return out.String()
}

// Cargo names are unique only within a source. A crates.io purl for a local or
// Git crate matches it against the advisories of an unrelated public package.
func TestOnlyRegistryCratesHaveRegistryIdentity(t *testing.T) {
	layer := makeLayer(t, nil, map[string]string{
		"bin/app": auditableELF(t, `{"packages":[
			{"name":"app","version":"1.0.0","source":"local","root":true},
			{"name":"helper","version":"1.0.0","source":"local"},
			{"name":"fork","version":"2.0.0+fork","source":"git","revision":"0123456789abcdef"},
			{"name":"private","version":"3.0.0","source":"registry"},
			{"name":"unknown","version":"4.0.0"},
			{"name":"cc","version":"1.2.3","source":"crates.io","kind":"build"},
			{"name":"shared","version":"1.2.3","source":"git","revision":"fedcba9876543210"},
			{"name":"shared","version":"1.2.3","source":"crates.io"}]}`),
		"bin/tool": auditableELF(t, `{"packages":[
			{"name":"helper","version":"1.0.0","source":"local"},
			{"name":"cc","version":"1.2.3","source":"crates.io"}]}`),
	})
	summary, err := ScanOCILayer(t.Context(), layer)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := Compose([]*LayerSummary{summary}, ComposeOptions{SourceName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var bom BOM
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	var got []string
	refs := make(map[string]bool)
	for _, c := range bom.Components {
		line := c.Name + "@" + c.Version + " " + c.PURL
		for _, p := range c.Properties {
			if p.Name == "bomscan:cargo:git.revision" {
				line += "#" + p.Value
			}
		}
		got = append(got, line)
		refs[c.BOMRef] = true
		if (c.Name == "helper" || c.Name == "cc") && len(c.Evidence.Occurrences) != 2 {
			t.Errorf("%s: expected both binaries, got %v", c.Name, c.Evidence.Occurrences)
		}
	}
	want := []string{
		"app@1.0.0 ",
		"cc@1.2.3 pkg:cargo/cc@1.2.3",
		"fork@2.0.0+fork #0123456789abcdef",
		"helper@1.0.0 ",
		"private@3.0.0 ",
		"shared@1.2.3 pkg:cargo/shared@1.2.3#fedcba9876543210",
		"unknown@4.0.0 ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("components:\n got %q\nwant %q", got, want)
	}
	if len(refs) != len(want) {
		t.Errorf("expected distinct references, got %v", refs)
	}
}
