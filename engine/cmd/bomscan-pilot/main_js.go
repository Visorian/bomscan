// The pilot worker runs one operation per Wasm instance. Both input and
// output stay in the browser, including the executable sent to the cataloger.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"strings"
	"syscall/js"

	"github.com/Visorian/bomscan/engine/internal/bundle"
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
		var context struct {
			Version string
			Files   map[string]string
		}
		if name != "" {
			if err := json.Unmarshal([]byte(name), &context); err != nil {
				return nil, err
			}
		}
		hints, err := recipe.InspectSourceFiles(bytes.NewReader(data), context.Version, context.Files)
		if err != nil {
			return nil, err
		}
		return json.Marshal(hints)
	case "executable":
		// Index the executable directly without copying large binaries into a
		// second tar buffer before streaming to the cataloger.
		return scanExecutable(name, data)
	case "tar":
		// The name is a file name unless the build describes its outputs.
		if !strings.HasPrefix(name, `{"versions":`) && !strings.HasPrefix(name, `{"copied":`) {
			break
		}
		var build bundle.Build
		if err := json.Unmarshal([]byte(name), &build); err != nil {
			return nil, err
		}
		return scanBuild(data, nil, build)
	case "wheels":
		return scanWheels(data)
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
