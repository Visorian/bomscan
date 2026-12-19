package recipe

import (
	"io/fs"
	"path"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// directRuntime recognizes a prebuilt Go command copied from the build context.
// Only the exact exec-form entry point can be substituted by the compiler.
// Other copies must come from real files in the selected checkout.
func directRuntime(lex *shell.Lex, args []instructions.ArgCommand, stage instructions.Stage) *SourceRuntime {
	base := stage.BaseName
	if (base != "scratch" && !strings.HasPrefix(base, "gcr.io/distroless/static")) || stage.Platform != "" || len(stage.Reset) != 0 {
		return nil
	}
	rt := &SourceRuntime{Base: base, Packages: []string{}, Links: []SourceLink{}}
	var copies []int
	var filename string
	for i, cmd := range stage.Commands {
		switch c := cmd.(type) {
		case *instructions.CopyCommand:
			if c.From != "" || !singleCopy(c) {
				return nil
			}
			// COPY to / retains the input filename. A root entry point
			// constrains a declared argument used as that filename.
			if c.DestPath == "/" {
				if key, ok := strings.CutPrefix(path.Base(c.SourcePaths[0]), "$"); ok && envName.MatchString(key) {
					if filename != "" {
						return nil
					}
					filename = key
				}
			}
			copies = append(copies, i)
		case *instructions.EntrypointCommand:
			if c.PrependShell || len(c.CmdLine) == 0 || !runtimePath(c.CmdLine[0]) || rt.Binary != "" {
				return nil
			}
			rt.Binary = c.CmdLine[0]
		case *instructions.WorkdirCommand:
			if c.Path != "/" {
				return nil
			}
		case *instructions.ArgCommand, *instructions.EnvCommand, *instructions.LabelCommand, *instructions.MaintainerCommand, *instructions.UserCommand,
			*instructions.ExposeCommand, *instructions.CmdCommand, *instructions.HealthCheckCommand, *instructions.StopSignalCommand:
		default:
			return nil
		}
	}
	if rt.Binary == "" {
		return nil
	}
	for _, i := range copies {
		c := stage.Commands[i].(*instructions.CopyCommand)
		globals := scriptValues{"TARGETOS": "linux", "TARGETARCH": "amd64", "TARGETPLATFORM": "linux/amd64"}
		if filename != "" && path.Dir(rt.Binary) == "/" && globals[filename] == "" {
			globals[filename] = path.Base(rt.Binary)
		}
		values := scriptEnv(lex, args, stage.Commands[:i], globals)
		src, missing, err := lex.ProcessWord(c.SourcePaths[0], values)
		src = strings.TrimPrefix(src, "./")
		if err != nil || len(missing) != 0 || src == "." || !sourcePath.MatchString(src) || !fs.ValidPath(src) {
			return nil
		}
		dest, missing, err := lex.ProcessWord(c.DestPath, values)
		if err != nil || len(missing) != 0 || dest == "" {
			return nil
		}
		if !strings.HasPrefix(dest, "/") {
			if base != "scratch" && !strings.HasSuffix(base, ":latest") {
				return nil
			}
			dest = "/" + strings.TrimPrefix(dest, "./")
		}
		if strings.HasSuffix(dest, "/") {
			dest += path.Base(src)
		}
		if !runtimePath(dest) {
			return nil
		}
		if dest == rt.Binary {
			if rt.Prebuilt != "" || path.Base(src) != path.Base(dest) {
				return nil
			}
			rt.Prebuilt = src
		} else {
			if conflictingPaths(dest, rt.Binary) {
				return nil
			}
			for _, f := range rt.Files {
				if conflictingPaths(f.Path, dest) {
					return nil
				}
			}
			rt.Files = append(rt.Files, ScriptCopy{Source: src, Path: dest})
		}
	}
	if rt.Prebuilt == "" {
		return nil
	}
	return rt
}
