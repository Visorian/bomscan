package recipe

import (
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

// SourceRuntime describes only the final filesystem changes the browser can
// reproduce around a single executable. No RUN text crosses into the guest.
type SourceRuntime struct {
	Prebuilt   string       `json:"prebuilt,omitempty"`
	Base       string       `json:"base"`
	Binary     string       `json:"binary"`
	Capability string       `json:"capability,omitempty"`
	Files      []ScriptCopy `json:"files,omitempty"`
	Packages   []string     `json:"packages"`
	Upgrade    bool         `json:"upgrade"`
	Links      []SourceLink `json:"links"`
}

type SourceLink struct {
	Path   string `json:"path"`
	Target string `json:"target"`
}

var (
	absolutePath = regexp.MustCompile(`^/[a-zA-Z0-9_./+-]+$`)
	apkName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]*$`)
	capability   = regexp.MustCompile(`^cap_[a-z0-9_]+=\+?[epi]+$`)
)

func runtimePath(p string) bool {
	return absolutePath.MatchString(p) && p != "/." && fs.ValidPath(p[1:])
}

func plainCopy(c *instructions.CopyCommand) bool {
	return singleCopy(c) && runtimePath(c.DestPath)
}

func sourceRuntime(stages []instructions.Stage, prebuilt bool) *SourceRuntime {
	last := len(stages) - 1
	final := stages[last]
	recipe := Recipe{Stages: stages}
	if _, inherited := recipe.BaseStage(last); inherited || final.Platform != "" || len(final.Reset) != 0 {
		return nil
	}
	rt := &SourceRuntime{Base: final.BaseName, Packages: []string{}, Links: []SourceLink{}}
	var entrypoint string
	for _, cmd := range final.Commands {
		switch c := cmd.(type) {
		case *instructions.CopyCommand:
			index, ok := recipe.StageIndex(c.From)
			if rt.Binary != "" || !ok || index >= last || !plainCopy(c) || !runtimePath(c.SourcePaths[0]) ||
				!rt.producesBinary(stages[index], c.SourcePaths[0], prebuilt) {
				return nil
			}
			rt.Binary = c.DestPath
			if prebuilt {
				rt.Prebuilt = path.Base(c.SourcePaths[0])
			}
		case *instructions.EntrypointCommand:
			entrypoint = ""
			if !c.PrependShell && len(c.CmdLine) > 0 {
				entrypoint = c.CmdLine[0]
			}
		case *instructions.RunCommand:
			if rt.Binary == "" || rt.Base == "scratch" || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || !c.PrependShell {
				return nil
			}
			for step := range strings.SplitSeq(strings.Join(c.CmdLine, " "), "&&") {
				if !rt.step(strings.Fields(step)) {
					return nil
				}
			}
		case *instructions.WorkdirCommand:
			if c.Path != "/" {
				return nil
			}
		case *instructions.LabelCommand, *instructions.UserCommand, *instructions.ExposeCommand,
			*instructions.CmdCommand, *instructions.HealthCheckCommand,
			*instructions.EnvCommand, *instructions.ArgCommand, *instructions.StopSignalCommand:
			// Metadata only.
		default:
			return nil
		}
	}
	// A staged file could also be data. Only substitute a missing executable
	// when its exact final path is the declared entry point.
	if rt.Binary == "" || (prebuilt && entrypoint != rt.Binary) {
		return nil
	}
	return rt
}

// Inspect the last writer. setcap preserves executable bytes but changes the
// filesystem fingerprint. Only the last assignment survives.
func (rt *SourceRuntime) producesBinary(stage instructions.Stage, file string, prebuilt bool) bool {
	for i := len(stage.Commands) - 1; i >= 0; i-- {
		switch c := stage.Commands[i].(type) {
		case *instructions.CopyCommand:
			return prebuilt && plainCopy(c) && c.From == "" && c.DestPath == file &&
				strings.TrimPrefix(c.SourcePaths[0], "./") == path.Base(file)
		case *instructions.RunCommand:
			commands := buildCommands(c)
			if len(commands) == 0 || len(c.FlagsUsed) != 0 {
				return false
			}
			last := commands[len(commands)-1]
			if len(commands) == 1 && len(last) == 3 && last[0] == "setcap" && capability.MatchString(last[1]) && last[2] == file {
				if rt.Capability == "" {
					rt.Capability = last[1]
				}
				continue
			}
			_, output, ok := goBuild(last)
			return ok && output == file
		default:
			return false
		}
	}
	return false
}

// A file or symlink cannot also serve as a directory for another output.
func conflictingPaths(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (rt *SourceRuntime) step(args []string) bool {
	if len(args) == 4 && args[0] == "ln" && args[1] == "-sf" && args[2] == rt.Binary && runtimePath(args[3]) {
		if conflictingPaths(args[3], rt.Binary) {
			return false
		}
		for _, link := range rt.Links {
			if conflictingPaths(link.Path, args[3]) {
				return false
			}
		}
		rt.Links = append(rt.Links, SourceLink{Path: args[3], Target: rt.Binary})
		return true
	}
	if len(args) < 2 || args[0] != "apk" || len(rt.Links) != 0 || len(rt.Packages) != 0 {
		return false
	}
	names := args[2:]
	if len(names) > 0 && names[0] == "--no-cache" {
		names = names[1:]
	}
	if args[1] == "upgrade" && len(names) == 0 && !rt.Upgrade {
		rt.Upgrade = true
		return true
	}
	if args[1] != "add" || len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !apkName.MatchString(name) {
			return false
		}
	}
	rt.Packages = names
	return true
}
