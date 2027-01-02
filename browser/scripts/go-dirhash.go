// Compiled into golang.org/x/mod/sumdb/dirhash by the browser SDK overlay.
package dirhash

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"syscall/js"
)

// hashNative computes Hash1 for a module ZIP. The browser inflates and hashes
// the files natively, which Wasm does several times slower.
func hashNative(archive string) (string, error) {
	source, err := zip.OpenReader(archive)
	if err != nil {
		return "", err
	}
	defer source.Close()
	files := slices.Clone(source.File)
	slices.SortFunc(files, func(a, b *zip.File) int { return strings.Compare(a.Name, b.Name) })
	entries := make([]any, len(files))
	for i, file := range files {
		if strings.Contains(file.Name, "\n") || (file.Method != zip.Deflate && file.Method != zip.Store) {
			return "", fmt.Errorf("dirhash: unsupported ZIP entry %q", file.Name)
		}
		entries[i] = []any{file.HeaderOffset(), file.CompressedSize64, file.UncompressedSize64, file.Method == zip.Deflate}
	}
	result := make(chan js.Value, 1)
	done := js.FuncOf(func(_ js.Value, args []js.Value) any {
		result <- args[0]
		return nil
	})
	defer done.Release()
	js.Global().Get("fs").Call("hashZip", archive, entries).Call("then", done, done)
	sums := <-result
	if sums.IsNull() {
		for _, file := range files {
			if _, err := file.DataOffset(); err != nil {
				return "", err
			}
		}
		return "", zip.ErrFormat
	}
	if !sums.InstanceOf(js.Global().Get("Array")) {
		return "", fmt.Errorf("dirhash: %s", sums.Call("toString").String())
	}
	hash := sha256.New()
	for i, file := range files {
		fmt.Fprintf(hash, "%s  %s\n", sums.Index(i).String(), file.Name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(hash.Sum(nil)), nil
}
