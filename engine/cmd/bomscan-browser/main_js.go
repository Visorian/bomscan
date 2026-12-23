// The dedicated browser worker supplies a synchronous, slice-based File reader.
// No archive bytes leave the worker.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"
	"syscall/js"

	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/imagearchive"
	"github.com/Visorian/bomscan/engine/internal/sboms"
)

var version = "dev"

type browserFile struct {
	read js.Value
}

func (f browserFile) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	data := f.read.Invoke(off, len(p))
	n := js.CopyBytesToGo(p, data)
	if n != len(p) {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

func scan() (result *imagearchive.Inventory, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("cannot read the image archive: %v", e)
		}
	}()
	global := js.Global()
	file := browserFile{global.Get("readArchive")}
	size := int64(global.Get("archiveSize").Float())
	name := global.Get("archiveName").String()
	return imagearchive.Scan(context.Background(), file, size, imagearchive.Options{
		Name:    name,
		Version: version,
		Progress: func(current, total int) {
			global.Call("layerProgress", current, total)
		},
	})
}

func main() {
	debug.SetMemoryLimit(192 << 20)
	result, err := scan()
	if err != nil {
		js.Global().Call("scanResult", "", "{}", err.Error())
		return
	}
	// The fields of the image's bundle record that the scan established.
	record, err := json.Marshal(struct {
		Platform *sboms.Platform `json:"platform,omitempty"`
		Coverage coverage.Report `json:"coverage"`
	}{result.Platform, result.Coverage})
	if err != nil {
		panic(err)
	}
	js.Global().Call("scanResult", string(result.SBOM), string(record), "")
}
