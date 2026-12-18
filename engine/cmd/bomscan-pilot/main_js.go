// The pilot worker runs one operation per Wasm instance. Both input and
// output stay in the browser, including the executable sent to the cataloger.
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"runtime/debug"
	"syscall/js"

	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/klauspost/compress/zstd"
)

var version = "dev"

func main() {
	debug.SetMemoryLimit(512 << 20)
	global := js.Global()
	input := global.Get("buildInput")
	data := make([]byte, input.Length())
	js.CopyBytesToGo(data, input)
	result, err := process(global.Get("operation").String(), global.Get("artifact").String(), data)
	if err != nil {
		global.Call("finish", js.Null(), err.Error())
		return
	}
	out := global.Get("Uint8Array").New(len(result))
	js.CopyBytesToJS(out, result)
	global.Call("finish", out, "")
}

func process(operation, name string, data []byte) ([]byte, error) {
	switch operation {
	case "decompress":
		decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(192<<20))
		if err != nil {
			return nil, err
		}
		defer decoder.Close()
		return decoder.DecodeAll(data, nil)
	case "executable":
		// The cataloger reads a tar stream. The Go artifact itself stays a
		// standalone Linux executable, without a synthetic container config.
		var buf bytes.Buffer
		buf.Grow(len(data) + 2048)
		w := tar.NewWriter(&buf)
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))}); err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		data = buf.Bytes()
	case "tar":
		// The JS build already produced a tar of the output directory.
	default:
		return nil, fmt.Errorf("unknown pilot operation %q", operation)
	}
	summary, err := catalog.ScanLayerTar(context.Background(), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return catalog.Compose([]*catalog.LayerSummary{summary}, catalog.ComposeOptions{
		SourceName:        name,
		SourceType:        "file",
		ToolVersion:       version,
		FailOnUnsupported: true,
	})
}
