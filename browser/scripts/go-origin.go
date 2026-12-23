// Compiled into cmd/go/internal/modfetch by the browser SDK overlay.
package modfetch

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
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
	archive := <-result
	if archive.Type() != js.TypeString {
		return p.versionError(version, fmt.Errorf("reading module source: %s", archive.Call("toString").String()))
	}
	defer os.Remove(archive.String())
	source, err := zip.OpenReader(archive.String())
	if err != nil {
		return err
	}
	defer source.Close()
	return moduleZip(dst, module.Version{Path: p.path, Version: version}, source.File)
}

type archived struct{ *zip.File }

func (f archived) Path() string                { return f.Name }
func (f archived) Lstat() (fs.FileInfo, error) { return f.FileInfo(), nil }

// moduleZip applies the same rules as modzip.Create, but keeps the files the
// browser already compressed.
func moduleZip(dst io.Writer, mod module.Version, source []*zip.File) error {
	files := make(map[string]*zip.File, len(source))
	list := make([]modzip.File, len(source))
	for i, file := range source {
		files[file.Name] = file
		list[i] = archived{file}
	}
	checked, err := modzip.CheckFiles(list)
	if err != nil {
		return err
	}
	out := zip.NewWriter(dst)
	for _, name := range checked.Valid {
		file := files[name]
		reader, err := file.OpenRaw()
		if err != nil {
			return err
		}
		writer, err := out.CreateRaw(&zip.FileHeader{
			Name:               mod.String() + "/" + name,
			Method:             file.Method,
			CRC32:              file.CRC32,
			CompressedSize64:   file.CompressedSize64,
			UncompressedSize64: file.UncompressedSize64,
		})
		if err != nil {
			return err
		}
		if _, err := io.Copy(writer, reader); err != nil {
			return err
		}
	}
	return out.Close()
}
