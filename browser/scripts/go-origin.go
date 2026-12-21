// Compiled into cmd/go/internal/modfetch by the browser SDK overlay.
package modfetch

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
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
	entries := awaitOrigin(js.Global().Call("bomscanReadOrigin", origin.URL, origin.Hash, origin.Subdir))
	if !entries.InstanceOf(js.Global().Get("Array")) {
		return p.versionError(version, fmt.Errorf("reading module source: %s", entries.Call("toString").String()))
	}
	files := make([]modzip.File, entries.Length())
	for i := range files {
		entry := entries.Index(i)
		files[i] = originFile{
			dataFile: dataFile{name: entry.Get("path").String()},
			source:   entry,
		}
	}
	return modzip.Create(dst, module.Version{Path: p.path, Version: version}, files)
}

func awaitOrigin(promise js.Value) js.Value {
	result := make(chan js.Value, 1)
	done := js.FuncOf(func(_ js.Value, args []js.Value) any {
		result <- args[0]
		return nil
	})
	defer done.Release()
	promise.Call("then", done, done)
	return <-result
}

// Only copy the file Create is reading. The Wasm heap cannot shrink
// after the archive is written.
type originFile struct {
	dataFile
	source js.Value
}

type originInfo struct {
	fs.FileInfo
	size int64
}

func (i originInfo) Size() int64 { return i.size }

func (f originFile) Lstat() (fs.FileInfo, error) {
	info, err := f.dataFile.Lstat()
	return originInfo{info, int64(f.source.Get("size").Int())}, err
}

func (f originFile) Open() (io.ReadCloser, error) {
	source := awaitOrigin(f.source.Call("open"))
	if !source.InstanceOf(js.Global().Get("Uint8Array")) {
		return nil, fmt.Errorf("reading module file: %s", source.Call("toString").String())
	}
	data := make([]byte, source.Length())
	js.CopyBytesToGo(data, source)
	return io.NopCloser(bytes.NewReader(data)), nil
}
