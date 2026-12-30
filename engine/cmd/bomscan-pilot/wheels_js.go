package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/Visorian/bomscan/engine/internal/coverage"
)

type wheelFile struct {
	path string
	*zip.File
}

// wheelReader inflates only the files the cataloger reads.
type wheelReader struct {
	files []wheelFile
	body  io.ReadCloser
}

func (r *wheelReader) Next() (*tar.Header, error) {
	if err := r.close(); err != nil {
		return nil, err
	}
	if len(r.files) == 0 {
		return nil, io.EOF
	}
	file := r.files[0]
	r.files = r.files[1:]
	r.body = &lazyFile{file: file.File}
	return &tar.Header{
		Name: file.path, Typeflag: tar.TypeReg,
		Mode: int64(file.Mode().Perm()), Size: int64(file.UncompressedSize64),
	}, nil
}

func (r *wheelReader) Read(p []byte) (int, error) { return r.body.Read(p) }

func (r *wheelReader) close() error {
	if r.body == nil {
		return nil
	}
	return r.body.Close()
}

type lazyFile struct {
	file *zip.File
	body io.ReadCloser
}

func (f *lazyFile) Read(p []byte) (int, error) {
	if f.body == nil {
		body, err := f.file.Open()
		if err != nil {
			return 0, err
		}
		f.body = body
	}
	return f.body.Read(p)
}

func (f *lazyFile) Close() error {
	if f.body == nil {
		return nil
	}
	return f.body.Close()
}

// installedPath maps a wheel entry to its place in site-packages. Installers
// unpack the subdirectories of name-version.data into their own locations.
func installedPath(name string) string {
	root, rest, _ := strings.Cut(name, "/")
	if strings.HasSuffix(root, ".data") {
		scheme, file, _ := strings.Cut(rest, "/")
		switch scheme {
		case "purelib", "platlib", "data":
			name = file
		case "scripts":
			name = "bin/" + file
		}
	}
	return "site-packages/" + name
}

func wheelFiles(name string, data []byte) ([]wheelFile, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("read wheel %s: %w", name, err)
	}
	var files []wheelFile
	metadata := false
	for _, file := range archive.File {
		if strings.HasSuffix(file.Name, "/") {
			continue
		}
		if !fs.ValidPath(file.Name) || strings.ContainsAny(file.Name, "\\\x00") {
			return nil, fmt.Errorf("invalid path %q in wheel %s", file.Name, name)
		}
		if ok, _ := path.Match("*.dist-info/METADATA", file.Name); ok {
			metadata = true
		}
		files = append(files, wheelFile{installedPath(file.Name), file})
	}
	if !metadata {
		return nil, fmt.Errorf("wheel %s has no metadata", name)
	}
	return files, nil
}

// scanWheels catalogs a tar of wheels as if they were installed together. It
// reports gaps instead of failing, since the lockfile still names each wheel.
func scanWheels(data []byte) ([]byte, error) {
	archive, err := readArtifact(data, false)
	if err != nil {
		return nil, err
	}
	reader := &wheelReader{}
	for _, name := range archive.names {
		files, err := wheelFiles(name, archive.files[name].content)
		if err != nil {
			return nil, err
		}
		reader.files = append(reader.files, files...)
	}
	layer, err := catalog.ScanLayerEntries(context.Background(), reader)
	if err = errors.Join(err, reader.close()); err != nil {
		return nil, err
	}
	doc, err := bundle.DocumentForBuild(layer.Bundles, bundle.Build{})
	if err != nil {
		return nil, err
	}
	layer.Bundles = nil
	sbom, report, err := catalog.Compose([]*catalog.LayerSummary{layer}, catalog.ComposeOptions{
		SourceName:     fmt.Sprintf("wheels@sha256:%x", sha256.Sum256(data)),
		SourceType:     "file",
		ToolVersion:    version,
		ExtraDocuments: [][]byte{nil, doc},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		SBOM     json.RawMessage `json:"sbom"`
		Coverage coverage.Report `json:"coverage"`
	}{sbom, report})
}
