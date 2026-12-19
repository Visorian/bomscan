// Compiled into cmd/go/internal/modfetch by the browser SDK overlay.
package modfetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"syscall/js"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"
)

// Fetch the commit recorded by the module proxy. cmd/go still checks the
// resulting archive against go.sum before making its packages available.
func (p *proxyRepo) originZip(ctx context.Context, dst io.Writer, version string, cause error) error {
	info, err := p.Stat(ctx, version)
	if err != nil || info.Origin == nil || info.Origin.VCS != "git" {
		return p.versionError(version, cause)
	}
	origin := info.Origin
	result := make(chan js.Value, 1)
	done := js.FuncOf(func(_ js.Value, args []js.Value) any {
		result <- args[0]
		return nil
	})
	defer done.Release()
	js.Global().Call("bomscanReadOrigin", origin.URL, origin.Hash, origin.Subdir).Call("then", done, done)
	entries := <-result
	mod := module.Version{Path: p.path, Version: version}
	if entries.InstanceOf(js.Global().Get("Uint8Array")) {
		archive := make([]byte, entries.Length())
		js.CopyBytesToGo(archive, entries)
		files, err := gitlabFiles(archive, origin.Hash, origin.Subdir)
		if err != nil {
			return p.versionError(version, err)
		}
		return modzip.Create(dst, mod, files)
	}
	if !entries.InstanceOf(js.Global().Get("Array")) {
		return p.versionError(version, fmt.Errorf("reading module source: %s", entries.Call("toString").String()))
	}
	files := make([]modzip.File, entries.Length())
	for i := range files {
		entry := entries.Index(i)
		bytes := entry.Index(1)
		data := make([]byte, bytes.Length())
		js.CopyBytesToGo(data, bytes)
		files[i] = dataFile{name: entry.Index(0).String(), data: data}
	}
	return modzip.Create(dst, mod, files)
}

// gitlabFiles reads a git archive entirely in memory. The global PAX comment
// identifies the requested commit. modzip excludes nested modules and vendor
// directories before cmd/go verifies the resulting module against go.sum.
func gitlabFiles(archive []byte, hash, subdir string) ([]modzip.File, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	input := &io.LimitedReader{R: gz, N: modzip.MaxZipFile + 1}
	tr := tar.NewReader(input)
	header, err := tr.Next()
	if err != nil || header.Typeflag != tar.TypeXGlobalHeader || header.PAXRecords["comment"] != hash {
		return nil, fmt.Errorf("GitLab archive does not identify commit %s", hash)
	}
	var files []modzip.File
	var root string
	var license []byte
	var hasLicense bool
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		dir, name, ok := strings.Cut(h.Name, "/")
		if root == "" {
			root = dir
		}
		if !ok || dir != root || !fs.ValidPath(strings.TrimSuffix(h.Name, "/")) || strings.ContainsAny(h.Name, "\\\x00") {
			return nil, fmt.Errorf("invalid GitLab archive path %q", h.Name)
		}
		if h.Typeflag == tar.TypeDir || h.Typeflag == tar.TypeSymlink {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > input.N {
			return nil, fmt.Errorf("invalid GitLab archive entry %q", h.Name)
		}
		if subdir != "" && name != "LICENSE" && !strings.HasPrefix(name, subdir+"/") {
			continue
		}
		data := make([]byte, h.Size)
		if _, err := io.ReadFull(tr, data); err != nil {
			return nil, err
		}
		if subdir != "" && name == "LICENSE" {
			license = data
			continue
		}
		name = strings.TrimPrefix(name, subdir+"/")
		if name == "LICENSE" {
			hasLicense = true
		}
		files = append(files, dataFile{name: name, data: data})
	}
	// Consume tar padding and verify the gzip trailer, still under the limit.
	if _, err := io.Copy(io.Discard, input); err != nil {
		return nil, err
	}
	if input.N == 0 || len(files) == 0 {
		return nil, fmt.Errorf("empty or oversized GitLab archive")
	}
	if license != nil && !hasLicense {
		files = append(files, dataFile{name: "LICENSE", data: license})
	}
	return files, nil
}
