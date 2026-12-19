package main

import (
	"archive/tar"
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func TestRuntimeWithWindowsHelper(t *testing.T) {
	// Minimal PE32 image with no resources or CLR metadata.
	image := make([]byte, 64+24+224+40)
	copy(image, "MZ")
	image[60] = 64
	copy(image[64:], "PE\x00\x00")
	order := binary.LittleEndian
	order.PutUint16(image[68:], pe.IMAGE_FILE_MACHINE_I386)
	image[70], image[84], image[86] = 1, 224, pe.IMAGE_FILE_EXECUTABLE_IMAGE
	order.PutUint16(image[88:], 0x10b)
	image[88+92] = 16
	scan := func(exe []byte) ([]byte, error) {
		t.Helper()
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		manifest := []byte(`{"name":"pkg","version":"2.1"}`)
		for name, data := range map[string][]byte{
			"a/node_modules/pkg/package.json":   manifest,
			"b/node_modules/pkg/package.json":   manifest,
			"b/node_modules/pkg/bin/helper.exe": exe,
		} {
			if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(data))}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return process("runtime", "{}", b.Bytes())
	}
	doc, err := scan(image)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Components []struct{ Name, Version string }
	}
	if err := json.Unmarshal(doc, &decoded); err != nil {
		t.Fatal(err)
	}
	var installs, helpers int
	for _, c := range decoded.Components {
		switch {
		case c.Name == "pkg" && c.Version == "2.1":
			installs++
		case c.Name == "helper" && c.Version == "UNKNOWN":
			helpers++
		}
	}
	if len(decoded.Components) != 3 || installs != 2 || helpers != 1 {
		t.Fatalf("components %v", decoded.Components)
	}
	for _, idx := range []int{pe.IMAGE_DIRECTORY_ENTRY_RESOURCE, pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR} {
		other := bytes.Clone(image)
		other[88+96+8*idx] = 1
		if _, err := scan(other); err == nil {
			t.Fatalf("accepted data directory %d", idx)
		}
	}
	if _, err := scan(image[:100]); err == nil {
		t.Fatal("accepted truncated image")
	}
}
