package catalog

import (
	"archive/tar"
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"unicode/utf16"
)

var le = binary.LittleEndian

func utf16z(text string) []byte {
	var b []byte
	for _, unit := range append(utf16.Encode([]rune(text)), 0) {
		b = le.AppendUint16(b, unit)
	}
	return b
}

func pad4(b []byte) []byte { return append(b, make([]byte, -len(b)&3)...) }

// versionNode encodes a length-prefixed node of a version resource.
func versionNode(key string, valueLength int, body ...[]byte) []byte {
	b := le.AppendUint16(make([]byte, 2), uint16(valueLength))
	b = append(b, 1, 0)
	b = append(b, utf16z(key)...)
	for _, part := range body {
		b = append(pad4(b), part...)
	}
	le.PutUint16(b, uint16(len(b)))
	return b
}

func versionResource(fields ...string) []byte {
	fixed := make([]byte, 52)
	for i, v := range []uint32{0xfeef04bd, 0x10000, 3<<16 | 2, 1 << 16} {
		le.PutUint32(fixed[4*i:], v)
	}
	var table [][]byte
	for i := 0; i < len(fields); i += 2 {
		table = append(table, versionNode(fields[i], len(fields[i+1])+1, utf16z(fields[i+1])))
	}
	return versionNode("VS_VERSION_INFO", len(fixed), fixed,
		versionNode("StringFileInfo", 0, versionNode("080904b0", 0, table...)),
		versionNode("VarFileInfo", 0, versionNode("Translation", 4, []byte{9, 8, 0xb0, 4})))
}

type resource struct {
	kind uint32
	data []byte
}

const resourceRVA = 0x3000

// resourceTree gives each resource its own type, one name and one language.
func resourceTree(resources ...resource) []byte {
	directory := func(count int) []byte {
		return le.AppendUint16(make([]byte, 14), uint16(count))
	}
	tree := directory(len(resources))
	at := len(tree) + 8*len(resources)
	var leaves []byte
	for _, r := range resources {
		tree = le.AppendUint32(le.AppendUint32(tree, r.kind), uint32(at)|1<<31)
		leaf := le.AppendUint32(le.AppendUint32(directory(1), 1), uint32(at+24)|1<<31)
		leaf = le.AppendUint32(le.AppendUint32(append(leaf, directory(1)...), 1033), uint32(at+48))
		leaf = le.AppendUint32(le.AppendUint32(leaf, uint32(resourceRVA+at+64)), uint32(len(r.data)))
		leaf = pad4(append(append(leaf, make([]byte, 8)...), r.data...))
		leaves = append(leaves, leaf...)
		at += len(leaf)
	}
	return append(tree, leaves...)
}

// program encodes a PE32 or PE32+ image with a code and a resource section.
func program(t *testing.T, wide bool, resources []byte) []byte {
	t.Helper()
	code := bytes.Repeat([]byte{0xc3}, 512)
	optional := any(&pe.OptionalHeader32{Magic: 0x10b, NumberOfRvaAndSizes: 16})
	size := binary.Size(pe.OptionalHeader32{})
	dirs := &optional.(*pe.OptionalHeader32).DataDirectory
	if wide {
		header := &pe.OptionalHeader64{Magic: 0x20b, NumberOfRvaAndSizes: 16}
		optional, size, dirs = header, binary.Size(*header), &header.DataDirectory
	}
	sections := []pe.SectionHeader32{{
		Name: [8]uint8{'.', 't', 'e', 'x', 't'}, VirtualAddress: 0x1000, VirtualSize: 512,
		PointerToRawData: 512, SizeOfRawData: 512,
	}}
	if resources != nil {
		dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE] = pe.DataDirectory{VirtualAddress: resourceRVA, Size: uint32(len(resources))}
		sections = append(sections, pe.SectionHeader32{
			Name: [8]uint8{'.', 'r', 's', 'r', 'c'}, VirtualAddress: resourceRVA, VirtualSize: uint32(len(resources)),
			PointerToRawData: 1024, SizeOfRawData: uint32(len(resources)),
		})
	}
	image := make([]byte, 64)
	copy(image, "MZ")
	image[60] = 64
	b := bytes.NewBuffer(append(image, "PE\x00\x00"...))
	for _, part := range []any{pe.FileHeader{
		Machine: pe.IMAGE_FILE_MACHINE_I386, NumberOfSections: uint16(len(sections)),
		SizeOfOptionalHeader: uint16(size), Characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE,
	}, optional, sections} {
		if err := binary.Write(b, le, part); err != nil {
			t.Fatal(err)
		}
	}
	b.Write(make([]byte, 512-b.Len()))
	b.Write(code)
	b.Write(resources)
	return b.Bytes()
}

// scanProgram catalogs one file from a directory and from a tar.
func scanProgram(t *testing.T, name string, data []byte) (packages []string, complete bool) {
	t.Helper()
	root := t.TempDir()
	file := filepath.Join(root, name)
	if err := os.WriteFile(file, data, 0o644); err != nil {
		t.Fatal(err)
	}
	dir, err := ScanLayerDir(t.Context(), root, false)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	stream, err := ScanLayerTar(t.Context(), &b)
	if err != nil {
		t.Fatal(err)
	}
	for i, layer := range []*LayerSummary{dir, stream} {
		doc, report, err := Compose([]*LayerSummary{layer}, ComposeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var bom BOM
		if err := json.Unmarshal(doc, &bom); err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, c := range bom.Components {
			if c.Type != "application" || c.PURL != "" || !slices.Contains(c.Properties, Property{Name: "syft:location:0:path", Value: "/" + name}) {
				t.Fatalf("component %+v", c)
			}
			found = append(found, c.Name+"@"+c.Version)
		}
		if i == 1 && (!slices.Equal(found, packages) || report.Complete != complete) {
			t.Fatalf("tar gives %v, complete %v; directory gives %v, complete %v", found, report.Complete, packages, complete)
		}
		packages, complete = found, report.Complete
	}
	return packages, complete
}

func TestNativeWindowsPrograms(t *testing.T) {
	manifest := resource{24, []byte("<assembly/>")}
	version := func(fields ...string) []byte {
		return resourceTree(resource{3, []byte("icon")}, resource{16, versionResource(fields...)}, manifest)
	}
	plain := program(t, false, nil)
	// MinGW leaves its symbols behind the last section.
	symbols := append(bytes.Clone(plain), make([]byte, 18)...)
	symbols = append(symbols, 4, 0, 0, 0)
	le.PutUint32(symbols[64+4+8:], uint32(len(plain)))
	le.PutUint32(symbols[64+4+12:], 1)
	signed := append(bytes.Clone(plain), make([]byte, 16)...)
	le.PutUint32(signed[64+24+96+8*pe.IMAGE_DIRECTORY_ENTRY_SECURITY:], uint32(len(plain)))
	le.PutUint32(signed[64+24+96+8*pe.IMAGE_DIRECTORY_ENTRY_SECURITY+4:], 16)

	for _, tc := range []struct {
		name, file, want string
		data             []byte
	}{
		{"no resources", "run.exe", "run@UNKNOWN", plain},
		{"manifest", "cli-64.exe", "cli-64@UNKNOWN", program(t, true, resourceTree(manifest))},
		{"upper case", "RUN.EXE", "RUN.EXE@UNKNOWN", plain},
		{"symbols", "run.exe", "run@UNKNOWN", symbols},
		{"signature", "run.exe", "run@UNKNOWN", signed},
		{"product", "t64.exe", "Simple Launcher@1.1.0.14", program(t, true, version(
			"CompanyName", "Someone", "FileDescription", "Launches", "FileVersion", "9", "ProductName", " Simple\t Launcher", "ProductVersion", "1.1.0.14 beta"))},
		{"Microsoft", "a.exe", "Tool@2.0", program(t, false, version(
			"CompanyName", "Microsoft Corporation", "FileDescription", "Tool", "ProductName", "Windows", "FileVersion", "2.0"))},
		{"fixed version", "a.exe", "a@3.2.1.0", program(t, false, version("ProductName", ""))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if packages, complete := scanProgram(t, tc.file, tc.data); !complete || !slices.Equal(packages, []string{tc.want}) {
				t.Fatalf("packages %v, complete %v", packages, complete)
			}
		})
	}
}

func TestOtherWindowsBinariesKeepTheirGap(t *testing.T) {
	plain := program(t, false, nil)
	edit := func(offset int, value uint32) []byte {
		data := bytes.Clone(plain)
		le.PutUint32(data[offset:], value)
		return data
	}
	with := func(content string) []byte {
		data := bytes.Clone(plain)
		copy(data[600:], content)
		return data
	}
	versioned := resource{16, versionResource("ProductName", "Tool", "ProductVersion", "1")}
	broken := versionResource("ProductName", "Tool")
	le.PutUint16(broken, uint16(len(broken)+8))
	const dirs = 64 + 24 + 96
	for _, tc := range []struct {
		name, file string
		data       []byte
	}{
		{"library", "a.dll", plain},
		{"library flag", "a.exe", edit(64+4+16, 224|(pe.IMAGE_FILE_EXECUTABLE_IMAGE|pe.IMAGE_FILE_DLL)<<16)},
		{"CLR header", "a.exe", edit(dirs+8*pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, 0x1000)},
		{".NET bundle", "a.exe", with(string(dotnetBundleSig))},
		{".NET metadata", "a.exe", with("BSJB\x01\x00\x01\x00")},
		{"Go", "a.exe", with("\xff Go buildinf:")},
		{"Rust audit", "a.exe", append(append(bytes.Clone(plain[:dirs+128]), ".dep-v0\x00"...), plain[dirs+136:]...)},
		{"packed", "a.exe", with("UPX!")},
		{"appended files", "a.exe", append(bytes.Clone(plain), "PK\x03\x04"...)},
		{"truncated", "a.exe", plain[:len(plain)-1]},
		{"embedded data", "a.exe", program(t, false, resourceTree(resource{10, []byte("MZ")}, versioned))},
		{"two versions", "a.exe", program(t, false, resourceTree(versioned, versioned))},
		{"broken version", "a.exe", program(t, false, resourceTree(resource{16, broken}))},
		{"resources outside", "a.exe", edit(dirs+8*pe.IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x9000)},
		{"empty resources", "a.exe", program(t, false, make([]byte, 16))},
		{"not a program", "a.exe", bytes.Repeat([]byte("MZ"), 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if packages, complete := scanProgram(t, tc.file, tc.data); complete || len(packages) > 0 {
				t.Fatalf("packages %v, complete %v", packages, complete)
			}
		})
	}
}
