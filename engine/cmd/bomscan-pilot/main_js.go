// The pilot worker runs one operation per Wasm instance. Both input and
// output stay in the browser, including the executable sent to the cataloger.
package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"syscall/js"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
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
	var runtime *runtimeInput
	switch operation {
	case "go-list":
		var args []string
		if err := json.Unmarshal(data, &args); err != nil {
			return nil, err
		}
		list, err := shim.GoListArgs(args)
		if err != nil {
			return nil, err
		}
		return json.Marshal(list)
	case "go-elf":
		var build struct {
			shim.GoBuild
			Stage   int
			Command int
		}
		if err := json.Unmarshal([]byte(name), &build); err != nil {
			return nil, err
		}
		build.RunID = shim.RunID(build.Stage, build.Command)
		return shim.GoBuildELF(build.GoBuild, data)
	case "ignore":
		matcher, err := recipe.ReadIgnore(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		var paths []string
		if err := json.Unmarshal([]byte(name), &paths); err != nil {
			return nil, err
		}
		ignored := []string{}
		for _, path := range paths {
			skip, err := matcher.MatchesOrParentMatches(path)
			if err != nil {
				return nil, err
			}
			if skip {
				ignored = append(ignored, path)
			}
		}
		return json.Marshal(ignored)
	case "recipe":
		hints, err := recipe.InspectSourceWithVersion(bytes.NewReader(data), name)
		if err != nil {
			return nil, err
		}
		return json.Marshal(hints)
	case "recipe-files":
		var files map[string]string
		if err := json.Unmarshal([]byte(name), &files); err != nil {
			return nil, err
		}
		hints, err := recipe.InspectSourceFiles(bytes.NewReader(data), files)
		if err != nil {
			return nil, err
		}
		return json.Marshal(hints)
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
	case "runtime":
		// The guest tar retains owners, but cannot transport file capabilities.
		runtime = new(runtimeInput)
		if err := json.Unmarshal([]byte(name), runtime); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown pilot operation %q", operation)
	}
	return scanArtifact(data, runtime)
}
