// Compiled into cmd/go/internal/modfetch by the browser SDK overlay.
package modfetch

import (
	"context"
	"fmt"
	"io"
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
	return modzip.Create(dst, module.Version{Path: p.path, Version: version}, files)
}
