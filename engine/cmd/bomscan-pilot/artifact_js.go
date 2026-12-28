package main

import (
	"archive/tar"
	"bytes"
	"cmp"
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
	"github.com/Visorian/bomscan/engine/internal/recipe"
)

type runtimeInput struct {
	recipe.SourceRuntime
	Copied []string `json:"copied"`
}

// Scan the assembled tree with native ownership and package precedence.
// Native builds attach bundled JavaScript as an inline document.
func scanArtifact(data []byte, runtime *runtimeInput) ([]byte, error) {
	return scanBuild(data, runtime, bundle.Build{})
}

func scanBuild(data []byte, runtime *runtimeInput, build bundle.Build) ([]byte, error) {
	files, err := readArtifact(data, runtime != nil)
	if err != nil {
		return nil, err
	}
	return scanIndexedArtifact(files, runtime, build)
}

func scanExecutable(rawName string, data []byte) ([]byte, error) {
	name := strings.TrimPrefix(rawName, "./")
	if !fs.ValidPath(name) || name == "." || strings.IndexByte(name, 0) >= 0 {
		return nil, fmt.Errorf("invalid build output %q", rawName)
	}
	files := map[string]*artifactFile{
		name: {kind: tar.TypeReg, mode: 0o755, content: data},
	}
	for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
		files[parent] = &artifactFile{kind: tar.TypeDir, mode: 0o755}
	}
	return scanIndexedArtifact(indexArtifact(files), nil, bundle.Build{})
}

func scanIndexedArtifact(files *artifact, runtime *runtimeInput, build bundle.Build) ([]byte, error) {
	if runtime != nil && runtime.Capability != "" {
		binary := files.files[strings.TrimPrefix(runtime.Binary, "/")]
		if binary == nil || binary.kind != tar.TypeReg {
			return nil, fmt.Errorf("missing capability target %q", runtime.Binary)
		}
		value, err := runtime.FileCapability()
		if err != nil {
			return nil, err
		}
		binary.xattrs = map[string]string{"security.capability": value}
	}
	digest := sha256.New()
	if err := files.writeTar(digest); err != nil {
		return nil, err
	}

	// Compose takes the first occurrence of a package in top-to-bottom
	// layer order for its component ID. Later copies have priority over
	// the install, but the filesystem digest above uses plain walk order.
	if runtime != nil && len(runtime.Copied) > 0 {
		priority := make(map[string]int, len(runtime.Copied))
		for _, name := range runtime.Copied {
			if file := files.files[name]; file == nil || file.kind != tar.TypeReg {
				return nil, fmt.Errorf("missing copied file %q", name)
			}
			priority[name] = 1
		}
		slices.SortStableFunc(files.names, func(a, b string) int { return cmp.Compare(priority[b], priority[a]) })
	}

	// ScanLayerDir reads each hardlink as a regular file. Its path may be
	// the only one that identifies a package database or executable.
	layer, err := catalog.ScanLayerEntries(context.Background(), &artifactReader{artifact: files})
	if err != nil {
		return nil, err
	}
	doc, err := bundle.DocumentForBuild(layer.Bundles, build)
	if err != nil {
		return nil, err
	}
	layer.Bundles = nil
	data, _, err := catalog.Compose([]*catalog.LayerSummary{layer}, catalog.ComposeOptions{
		SourceName:          fmt.Sprintf("filesystem@sha256:%x", digest.Sum(nil)),
		SourceType:          "file",
		ToolVersion:         version,
		FailOnUnsupported:   true,
		SeparateNPMInstalls: files.catalogExecutables(layer),
		// Native builds reserve slot zero for the provenance document,
		// even when no native packages were copied from another stage.
		ExtraDocuments: [][]byte{nil, doc},
	})
	return data, err
}

// WalkDir visits each directory's children before the next sibling.
func walkKey(name string) string {
	return strings.ReplaceAll(name, "/", "\x00")
}

type artifactFile struct {
	kind    byte
	mode    int64
	uid     int
	gid     int
	link    string
	xattrs  map[string]string
	content []byte
}

type artifact struct {
	names []string
	files map[string]*artifactFile
}

// Index the archive without extracting it. Symlinks are inert text, including
// absolute targets such as /bin/busybox. No entry may be written through one.
func readArtifact(data []byte, keepOwners bool) (*artifact, error) {
	files := make(map[string]*artifactFile)
	raw := bytes.NewReader(data)
	r := tar.NewReader(raw)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
			if name == "" || name == "." {
				continue
			}
		}
		if !fs.ValidPath(name) || name == "." || strings.IndexByte(name, 0) >= 0 {
			return nil, fmt.Errorf("invalid build output %q", h.Name)
		}
		if old := files[name]; old != nil && (h.Typeflag != tar.TypeDir || old.kind != tar.TypeDir) {
			return nil, fmt.Errorf("conflicting build output %q", name)
		}
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if old := files[parent]; old != nil {
				if old.kind != tar.TypeDir {
					return nil, fmt.Errorf("build output %q is not a directory", parent)
				}
				break
			}
			files[parent] = &artifactFile{kind: tar.TypeDir, mode: 0o755}
		}
		file := &artifactFile{kind: h.Typeflag, mode: h.Mode & 0o7777}
		// A runtime base retains its numeric owners. COPY of host outputs
		// normalizes them to root, regardless of the user running the build.
		if keepOwners {
			file.uid, file.gid = h.Uid, h.Gid
		}
		switch h.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			if h.Size < 0 || h.Size > int64(raw.Len()) {
				return nil, io.ErrUnexpectedEOF
			}
			// Retain a slice of the input instead of copying a large executable.
			start := len(data) - raw.Len()
			file.content = data[start : start+int(h.Size)]
		case tar.TypeSymlink:
			file.mode, file.link = 0o777, h.Linkname
		case tar.TypeLink:
			// Resolve only an exact, previously indexed regular file. A hardlink
			// shares the target's mode and contents, regardless of its own header.
			file = files[strings.TrimPrefix(h.Linkname, "./")]
			if file == nil || file.kind != tar.TypeReg {
				return nil, fmt.Errorf("invalid hardlink %q to %q", name, h.Linkname)
			}
		default:
			return nil, fmt.Errorf("unsupported build output %q", h.Name)
		}
		files[name] = file
	}

	return indexArtifact(files), nil
}

func indexArtifact(files map[string]*artifactFile) *artifact {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, walkKey(name))
	}
	slices.Sort(names)
	for i, key := range names {
		names[i] = strings.ReplaceAll(key, "\x00", "/")
	}
	return &artifact{names, files}
}

func (file *artifactFile) header(name string) *tar.Header {
	return &tar.Header{
		Name: name, Typeflag: file.kind, Linkname: file.link, Mode: file.mode,
		Uid: file.uid, Gid: file.gid, Xattrs: file.xattrs, ModTime: time.Unix(0, 0).UTC(),
		Size: int64(len(file.content)),
	}
}

// Each hardlink points to the same indexed file. Expose its bytes again at
// each path, as the native directory scanner does.
type artifactReader struct {
	*artifact
	bytes.Reader
	next int
}

func (r *artifactReader) Next() (*tar.Header, error) {
	if r.next == len(r.names) {
		return nil, io.EOF
	}
	name := r.names[r.next]
	r.next++
	file := r.files[name]
	r.Reset(file.content)
	return file.header(name), nil
}

// Match rootfs.Digest, including numeric ownership, special mode
// bits and the first path of each hardlink group in directory walk order.
func (a *artifact) writeTar(out io.Writer) error {
	w := tar.NewWriter(out)
	first := make(map[*artifactFile]string)
	for _, name := range a.names {
		file := a.files[name]
		h := file.header(name)
		content := file.content
		if file.kind == tar.TypeReg {
			if target := first[file]; target != "" {
				h.Typeflag, h.Linkname, content = tar.TypeLink, target, nil
			} else {
				first[file] = name
			}
		}
		h.Size = int64(len(content))
		if err := w.WriteHeader(h); err != nil {
			return err
		}
		if _, err := w.Write(content); err != nil {
			return err
		}
	}
	return w.Close()
}
