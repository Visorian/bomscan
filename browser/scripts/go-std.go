// Writes the parts of a Go SDK that go list reads to a gzipped tar on stdout.
// Package loading never looks past build constraints and imports, so function
// bodies, assembly and prebuilt objects would only slow down the download.
package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path"
	"regexp"
	"strings"
)

var constraint = regexp.MustCompile(`(?m)^//go:build .*$`)

func header(name string, data []byte) ([]byte, error) {
	switch path.Ext(name) {
	case ".mod", ".sum", ".txt", ".env":
		return data, nil
	case ".go":
	default:
		if line := constraint.Find(data); line != nil {
			return append(line, "\n\n"...), nil
		}
		return nil, nil
	}
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, data, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	end := file.Name.End()
	for _, spec := range file.Imports {
		// Embed directives can follow anywhere in the file.
		if spec.Path.Value == `"embed"` {
			return data, nil
		}
	}
	for _, decl := range file.Decls {
		end = max(end, decl.End())
	}
	return append(data[:files.Position(end).Offset:len(data)], '\n'), nil
}

func main() {
	root := os.DirFS(os.Args[1])
	zip, err := gzip.NewWriterLevel(os.Stdout, gzip.BestCompression)
	if err != nil {
		log.Fatal(err)
	}
	out := tar.NewWriter(zip)
	add := func(name string) error {
		data, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		if data, err = header(name, data); err != nil {
			return err
		}
		if err := out.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err = bytes.NewReader(data).WriteTo(out)
		return err
	}
	err = fs.WalkDir(root, "src", func(name string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case name == "src/cmd" || entry.Name() == "testdata":
			return fs.SkipDir
		case entry.Type().IsRegular() && !strings.HasSuffix(name, "_test.go"):
			return add(name)
		}
		return nil
	})
	if err := cmp.Or(err, add("go.env"), out.Close(), zip.Close()); err != nil {
		log.Fatal(err)
	}
}
