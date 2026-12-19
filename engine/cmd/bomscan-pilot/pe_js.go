package main

import (
	"archive/tar"
	"debug/pe"
	"encoding/binary"
	"path"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/catalog"
)

// Only parse fixed-size headers. The guest can supply arbitrary offsets and
// section counts. Resource versions and managed assemblies still require Syft.
func plainExecutable(data []byte) bool {
	if len(data) < 64 || string(data[:2]) != "MZ" {
		return false
	}
	order := binary.LittleEndian
	offset := uint64(order.Uint32(data[60:]))
	if offset < 64 || offset+24 > uint64(len(data)) || string(data[offset:offset+4]) != "PE\x00\x00" {
		return false
	}
	var hdr pe.FileHeader
	if _, err := binary.Decode(data[offset+4:], order, &hdr); err != nil ||
		hdr.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || hdr.NumberOfSections == 0 ||
		hdr.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return false
	}
	start := offset + 24
	end := start + uint64(hdr.SizeOfOptionalHeader)
	if end+40*uint64(hdr.NumberOfSections) > uint64(len(data)) || hdr.SizeOfOptionalHeader < 2 {
		return false
	}
	var dirs [16]pe.DataDirectory
	switch order.Uint16(data[start:]) {
	case 0x10b:
		var h pe.OptionalHeader32
		if _, err := binary.Decode(data[start:end], order, &h); err != nil || h.NumberOfRvaAndSizes != 16 {
			return false
		}
		dirs = h.DataDirectory
	case 0x20b:
		var h pe.OptionalHeader64
		if _, err := binary.Decode(data[start:end], order, &h); err != nil || h.NumberOfRvaAndSizes != 16 {
			return false
		}
		dirs = h.DataDirectory
	default:
		return false
	}
	return dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE] == (pe.DataDirectory{}) &&
		dirs[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] == (pe.DataDirectory{})
}

// Native Bomscan sends the whole tree to Syft when a PE survives. For this
// subset Syft uses the executable stem and keeps npm installations separate.
func (a *artifact) catalogExecutables(layer *catalog.LayerSummary) bool {
	var found bool
	remaining := layer.Unsupported[:0]
	for _, marker := range layer.Unsupported {
		name := path.Base(marker.Path)
		ext := path.Ext(name)
		file := a.files[strings.TrimPrefix(marker.Path, "/")]
		if marker.Reason != "pe-dotnet-binary" || !strings.EqualFold(ext, ".exe") ||
			file == nil || file.kind != tar.TypeReg || !plainExecutable(file.content) {
			remaining = append(remaining, marker)
			continue
		}
		found = true
		layer.Findings = append(layer.Findings, catalog.Finding{
			Path: marker.Path, Type: "application", Ecosystem: "generic",
			PackageType: "binary", FoundBy: "pe-binary-package-cataloger",
			Name: strings.TrimSuffix(name, ext), Version: "UNKNOWN",
		})
	}
	layer.Unsupported = remaining
	return found
}
