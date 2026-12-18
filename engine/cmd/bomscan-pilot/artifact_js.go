package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/catalog"
)

// A pilot artifact represents the files copied to / in a FROM scratch build.
// The native build attaches bundled JavaScript as an inline document. Sending
// it as OCI layer evidence instead changes the component references.
func scanArtifact(data []byte) ([]byte, error) {
	source, err := filesystemName(data)
	if err != nil {
		return nil, err
	}
	layer, err := catalog.ScanLayerTar(context.Background(), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	// Compose uses the first path for a repeated package's component ID.
	// Native scans encounter it in directory walk order, regardless of tar order.
	slices.SortStableFunc(layer.Findings, func(a, b catalog.Finding) int {
		return strings.Compare(walkKey(a.Path), walkKey(b.Path))
	})
	doc, err := bundle.Document(layer.Bundles)
	if err != nil {
		return nil, err
	}
	layer.Bundles = nil
	return catalog.Compose([]*catalog.LayerSummary{layer}, catalog.ComposeOptions{
		SourceName:        source,
		SourceType:        "file",
		ToolVersion:       version,
		FailOnUnsupported: true,
		// Native builds reserve slot zero for the provenance document,
		// even when no native packages were copied from another stage.
		ExtraDocuments: [][]byte{nil, doc},
	})
}

// WalkDir visits each directory's children before the next sibling.
func walkKey(name string) string {
	return strings.ReplaceAll(name, "/", "\x00")
}

// Match rootfs.Digest for the pilot's root-owned regular files and directories.
// The guest can omit parent directories and emit files in any order. Keep
// slices of the input archive so hashing a large executable needs no extra copy.
func filesystemName(data []byte) (string, error) {
	type entry struct {
		mode    int64
		dir     bool
		content []byte
	}
	files := map[string]entry{}
	raw := bytes.NewReader(data)
	r := tar.NewReader(raw)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		dir := h.Typeflag == tar.TypeDir
		if dir && (name == "" || name == ".") {
			continue
		}
		if !fs.ValidPath(name) || name == "." || strings.IndexByte(name, 0) >= 0 || (!dir && h.Typeflag != tar.TypeReg) {
			return "", fmt.Errorf("invalid build output %q", h.Name)
		}
		if old, ok := files[name]; ok && (!dir || !old.dir) {
			return "", fmt.Errorf("conflicting build output %q", name)
		}
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if old, ok := files[parent]; ok {
				if !old.dir {
					return "", fmt.Errorf("build output %q is not a directory", parent)
				}
				break
			}
			files[parent] = entry{mode: 0o755, dir: true}
		}
		start := len(data) - raw.Len()
		if h.Size < 0 || h.Size > int64(raw.Len()) {
			return "", io.ErrUnexpectedEOF
		}
		files[name] = entry{mode: h.Mode & 0o777, dir: dir, content: data[start : start+int(h.Size)]}
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, walkKey(name))
	}
	slices.Sort(names)
	hash := sha256.New()
	w := tar.NewWriter(hash)
	for _, key := range names {
		name := strings.ReplaceAll(key, "\x00", "/")
		file := files[name]
		h := tar.Header{Name: name, Mode: file.mode, Size: int64(len(file.content)), ModTime: time.Unix(0, 0).UTC(), Typeflag: tar.TypeReg}
		if file.dir {
			h.Typeflag = tar.TypeDir
		}
		if err := w.WriteHeader(&h); err != nil {
			return "", err
		}
		if _, err := w.Write(file.content); err != nil {
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return fmt.Sprintf("filesystem@sha256:%x", hash.Sum(nil)), nil
}
