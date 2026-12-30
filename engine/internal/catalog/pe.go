package catalog

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
)

const (
	peCataloger = "pe-binary-package-cataloger"
	peReason    = "pe-dotnet-binary"
	maxPEBytes  = 16 << 20

	peResourceVersion = 16
	peSubdirectory    = 1 << 31
	peFixedInfoSize   = 52
	peFixedInfoMagic  = 0xfeef04bd
)

// peContents mark programs that carry packages of their own, or that are packed
// so that such packages cannot be seen.
var peContents = [][]byte{
	dotnetBundleSig,
	[]byte("BSJB\x01\x00\x01\x00"), // .NET metadata
	[]byte("C\x00L\x00R\x00D\x00E\x00B\x00U\x00G\x00I\x00N\x00F\x00O\x00"),
	[]byte("\xff Go buildinf:"),
	[]byte("__svm_version_info"), // GraalVM native image
	[]byte("UPX!"),
}

// inspectPE returns the package that Syft reports for a native Windows program.
// It returns nil for libraries and for programs that are managed, damaged or can
// hold other packages, so that their gap remains.
func inspectPE(filePath string, src io.Reader, size int64) ([]Finding, error) {
	if !strings.EqualFold(path.Ext(filePath), ".exe") || size > maxPEBytes {
		return nil, nil
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(src, data); err != nil {
		return nil, err
	}
	resources, ok := readPE(data)
	if !ok || slices.ContainsFunc(peContents, func(mark []byte) bool { return bytes.Contains(data, mark) }) {
		return nil, nil
	}
	fields, ok := resources.version()
	if !ok {
		return nil, nil
	}
	name := peName(fields)
	if name == "" {
		name = strings.TrimSuffix(path.Base(filePath), ".exe")
	}
	version := peVersion(fields["ProductVersion"])
	if version == "" {
		version = peVersion(fields["FileVersion"])
	}
	if version == "" {
		version = "UNKNOWN"
	}
	return []Finding{{
		Path: filePath, Type: "application", Ecosystem: "pe", PackageType: "binary",
		FoundBy: peCataloger, Name: name, Version: version,
		ExtraProps: []Property{{Name: "syft:package:metadataType", Value: "pe-binary"}},
	}}, nil
}

type peResources struct {
	data []byte
	rva  uint32
}

// readPE locates the resources of a native program that ends with its last
// section, symbol table or signature. debug/pe.NewFile is no option, because it
// allocates the relocations of every section that the file declares.
func readPE(data []byte) (peResources, bool) {
	var none peResources
	if len(data) < 64 || string(data[:2]) != "MZ" {
		return none, false
	}
	order := binary.LittleEndian
	offset := uint64(order.Uint32(data[60:]))
	if offset < 64 || offset+24 > uint64(len(data)) || string(data[offset:offset+4]) != "PE\x00\x00" {
		return none, false
	}
	var hdr pe.FileHeader
	if _, err := binary.Decode(data[offset+4:], order, &hdr); err != nil ||
		hdr.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || hdr.NumberOfSections == 0 ||
		hdr.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return none, false
	}
	start := offset + 24
	table := start + uint64(hdr.SizeOfOptionalHeader)
	end := table + 40*uint64(hdr.NumberOfSections)
	if end > uint64(len(data)) || hdr.SizeOfOptionalHeader < 2 {
		return none, false
	}
	var dirs [16]pe.DataDirectory
	switch order.Uint16(data[start:]) {
	case 0x10b:
		var h pe.OptionalHeader32
		if _, err := binary.Decode(data[start:table], order, &h); err != nil || h.NumberOfRvaAndSizes != 16 {
			return none, false
		}
		dirs = h.DataDirectory
	case 0x20b:
		var h pe.OptionalHeader64
		if _, err := binary.Decode(data[start:table], order, &h); err != nil || h.NumberOfRvaAndSizes != 16 {
			return none, false
		}
		dirs = h.DataDirectory
	default:
		return none, false
	}
	if dirs[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] != (pe.DataDirectory{}) {
		return none, false
	}

	dir := dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
	resources := peResources{rva: dir.VirtualAddress}
	for header := table; header < table+40*uint64(hdr.NumberOfSections); header += 40 {
		var section pe.SectionHeader32
		if _, err := binary.Decode(data[header:], order, &section); err != nil || string(section.Name[:]) == ".dep-v0\x00" {
			return none, false
		}
		if section.SizeOfRawData == 0 {
			continue
		}
		raw := uint64(section.PointerToRawData)
		rawEnd := raw + uint64(section.SizeOfRawData)
		if rawEnd > uint64(len(data)) {
			return none, false
		}
		end = max(end, rawEnd)
		if dir.Size == 0 || resources.data != nil || dir.VirtualAddress < section.VirtualAddress {
			continue
		}
		from := uint64(dir.VirtualAddress - section.VirtualAddress)
		if to := from + uint64(dir.Size); to <= uint64(min(section.SizeOfRawData, section.VirtualSize)) {
			resources.data = data[raw+from : raw+to]
		}
	}
	if resources.data == nil && dir != (pe.DataDirectory{}) {
		return none, false
	}

	// MinGW appends a symbol table and its strings, and signing a certificate.
	// Installers and self-extracting programs append files instead.
	if symbols := uint64(hdr.PointerToSymbolTable); symbols != 0 {
		names := symbols + 18*uint64(hdr.NumberOfSymbols)
		if names+4 > uint64(len(data)) {
			return none, false
		}
		end = max(end, names+uint64(order.Uint32(data[names:])))
	}
	if cert := dirs[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]; cert.Size != 0 && uint64(cert.VirtualAddress) == (end+7)&^7 {
		end = uint64(cert.VirtualAddress) + uint64(cert.Size)
	}
	return resources, end == uint64(len(data))
}

type peResourceEntry struct{ ID, Offset uint32 }

func (r peResources) entries(offset uint32) []peResourceEntry {
	start := uint64(offset) + 16
	if start > uint64(len(r.data)) {
		return nil
	}
	order := binary.LittleEndian
	count := uint64(order.Uint16(r.data[start-4:])) + uint64(order.Uint16(r.data[start-2:]))
	if start+8*count > uint64(len(r.data)) {
		return nil
	}
	entries := make([]peResourceEntry, count)
	for i := range entries {
		at := start + 8*uint64(i)
		entries[i] = peResourceEntry{order.Uint32(r.data[at:]), order.Uint32(r.data[at+4:])}
	}
	return entries
}

// version returns the strings of the version resource, or nil without one.
// Resources are a tree of types, names and languages.
func (r peResources) version() (map[string]string, bool) {
	if r.data == nil {
		return nil, true
	}
	types := r.entries(0)
	if len(types) == 0 {
		return nil, false
	}
	var entry peResourceEntry
	for _, t := range types {
		switch t.ID {
		case peResourceVersion:
			if entry.ID != 0 {
				return nil, false
			}
			entry = t
		case 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 21, 22, 24:
			// Cursors, icons, menus, dialogs, text, fonts and manifests.
		default:
			return nil, false // Raw data and custom types can embed other files.
		}
	}
	if entry.ID == 0 {
		return nil, true
	}
	for range 2 {
		if entry.Offset&peSubdirectory == 0 {
			return nil, false
		}
		// Syft merges the strings of several version resources.
		next := r.entries(entry.Offset &^ peSubdirectory)
		if len(next) != 1 {
			return nil, false
		}
		entry = next[0]
	}
	at := uint64(entry.Offset)
	if at+16 > uint64(len(r.data)) {
		return nil, false
	}
	rva, size := binary.LittleEndian.Uint32(r.data[at:]), binary.LittleEndian.Uint32(r.data[at+4:])
	if rva < r.rva || uint64(rva-r.rva)+uint64(size) > uint64(len(r.data)) {
		return nil, false
	}
	return parsePEVersion(r.data[rva-r.rva:][:size])
}

// peBlock is a node of a version resource. Its body holds the value and children.
type peBlock struct {
	key         string
	valueLength uint16
	body        []byte
}

func nextPEBlock(data []byte) (block peBlock, rest []byte, ok bool) {
	order := binary.LittleEndian
	if len(data) < 6 {
		return block, nil, false
	}
	length := int(order.Uint16(data))
	if length < 6 || length > len(data) {
		return block, nil, false
	}
	key, size := peText(data[6:length])
	block = peBlock{key, order.Uint16(data[2:]), data[min(align4(6+size), length):length]}
	return block, data[min(align4(length), len(data)):], true
}

func align4(n int) int { return (n + 3) &^ 3 }

// peText decodes UTF-16 up to a terminator and returns the bytes it used.
func peText(data []byte) (string, int) {
	var units []uint16
	for i := 0; i+2 <= len(data); i += 2 {
		unit := binary.LittleEndian.Uint16(data[i:])
		if unit == 0 {
			return string(utf16.Decode(units)), i + 2
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units)), len(data)
}

func parsePEVersion(data []byte) (map[string]string, bool) {
	order := binary.LittleEndian
	root, _, ok := nextPEBlock(data)
	if !ok || root.key != "VS_VERSION_INFO" || root.valueLength != peFixedInfoSize ||
		len(root.body) < peFixedInfoSize || order.Uint32(root.body) != peFixedInfoMagic {
		return nil, false
	}
	fields := make(map[string]string)
	for rest := root.body[peFixedInfoSize:]; len(rest) > 0; {
		var info peBlock
		if info, rest, ok = nextPEBlock(rest); !ok {
			return nil, false
		}
		if info.key != "StringFileInfo" {
			continue
		}
		// Each table holds one language. Syft reads the first.
		table, _, ok := nextPEBlock(info.body)
		if !ok {
			return nil, false
		}
		for text := table.body; len(text) > 0; {
			var field peBlock
			if field, text, ok = nextPEBlock(text); !ok {
				return nil, false
			}
			if field.valueLength > 0 {
				fields[field.key], _ = peText(field.body)
			}
		}
	}
	if fields["FileVersion"] == "" {
		high, low := order.Uint32(root.body[8:]), order.Uint32(root.body[12:])
		fields["FileVersion"] = fmt.Sprintf("%d.%d.%d.%d", high>>16, high&0xffff, low>>16, low&0xffff)
	}
	return fields, true
}

// peName follows Syft: Microsoft gives many programs the same product name.
func peName(fields map[string]string) string {
	names := []string{"ProductName", "FileDescription", "InternalName", "OriginalFilename"}
	if strings.Contains(strings.ToLower(fields["CompanyName"]+"\n"+fields["ProductName"]), "microsoft") {
		names = append(names[1:], names[0])
	}
	for _, key := range names {
		text := strings.Map(func(r rune) rune {
			if r < ' ' && !unicode.IsSpace(r) {
				return -1
			}
			return r
		}, fields[key])
		if text = strings.Join(strings.Fields(text), " "); text != "" {
			return text
		}
	}
	return ""
}

// peVersion drops the words after a version, as in "10.0.1 beta".
func peVersion(text string) string {
	words := strings.Fields(text)
	digits := func(word string) bool { return strings.ContainsAny(word, "0123456789") }
	for i := 1; i < len(words); i++ {
		if slices.ContainsFunc(words[:i], digits) && !digits(words[i]) {
			words = words[:i]
		}
	}
	return strings.Join(words, " ")
}
