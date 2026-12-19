package recipe

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

// SourceRuntime describes the executable and package inputs the browser can
// reproduce. InventoryOnly plans deliberately omit other filesystem changes.
type SourceRuntime struct {
	InventoryOnly      bool              `json:"inventoryOnly,omitempty"` // The package inventory omits non-package filesystem changes.
	DefaultMake        bool              `json:"defaultMake,omitempty"`
	MakeOutput         string            `json:"makeOutput,omitempty"`  // Relative path the Makefile must prove it produces.
	SourcePaths        []string          `json:"sourcePaths,omitempty"` // Same-path builder copies instead of a full checkout.
	CopyContext        string            `json:"copyContext,omitempty"`
	CopyBinary         string            `json:"copyBinary,omitempty"`
	CheckScript        string            `json:"checkScript,omitempty"`    // A subsequent local script wasn't executed.
	ImplicitOutput     bool              `json:"implicitOutput,omitempty"` // The output name came from the COPY, not an explicit -o.
	Prebuilt           string            `json:"prebuilt,omitempty"`
	Builder            string            `json:"builder,omitempty"`
	BuilderStage       int               `json:"builderStage,omitempty"`   // Index of the stage producing the binary.
	BuilderCommand     int               `json:"builderCommand,omitempty"` // Index of the build RUN within that stage.
	WorkDir            string            `json:"workDir,omitempty"`
	MakeTarget         string            `json:"makeTarget,omitempty"`
	BuildArgs          []string          `json:"buildArgs,omitempty"` // Direct Go argv starting with "build", for the scan-only shim.
	Context            bool              `json:"context,omitempty"`   // The build copied the whole context and permits VCS stamping.
	Base               string            `json:"base"`
	Binary             string            `json:"binary"`
	Capability         string            `json:"capability,omitempty"`
	Files              []ScriptCopy      `json:"files,omitempty"`
	Packages           []string          `json:"packages"`
	Upgrade            bool              `json:"upgrade"`
	InstallBeforeCopy  bool              `json:"installBeforeCopy,omitempty"`
	UpdateCertificates bool              `json:"updateCertificates,omitempty"`
	Links              []SourceLink      `json:"links"`
	Downloads          []RuntimeDownload `json:"downloads,omitempty"`
}

type SourceLink struct {
	Path   string `json:"path"`
	Target string `json:"target"`
}

var (
	absolutePath = regexp.MustCompile(`^/[a-zA-Z0-9_./+-]+$`)
	plainName    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]*$`)
	capability   = regexp.MustCompile(`^cap_[a-z0-9_]+=\+?[epi]+$`)
)

func runtimePath(p string) bool {
	return absolutePath.MatchString(p) && p != "/." && fs.ValidPath(p[1:])
}

func plainCopy(c *instructions.CopyCommand) bool {
	return singleCopy(c) && runtimePath(c.DestPath)
}

func sourceRuntime(globals []instructions.ArgCommand, stages []instructions.Stage, infer bool) *SourceRuntime {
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
			if rt.Binary != "" || !ok || index >= last || !singleCopy(c) || !runtimePath(c.SourcePaths[0]) ||
				!rt.producesBinary(globals, stages[index], c.SourcePaths[0], infer) {
				return nil
			}
			rt.Binary = c.DestPath
			if strings.HasSuffix(rt.Binary, "/") {
				rt.Binary += path.Base(c.SourcePaths[0])
			}
			if !runtimePath(rt.Binary) {
				return nil
			}
			if rt.Prebuilt == "" {
				rt.BuilderStage = index
				for {
					parent, inherited := recipe.BaseStage(index)
					if !inherited {
						break
					}
					index = parent
				}
				rt.Builder = stages[index].BaseName
			}
		case *instructions.EntrypointCommand:
			entrypoint = ""
			if !c.PrependShell && len(c.CmdLine) > 0 {
				entrypoint = c.CmdLine[0]
			}
		case *instructions.RunCommand:
			if rt.Base == "scratch" || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || !c.PrependShell {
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
		case *instructions.LabelCommand, *instructions.MaintainerCommand, *instructions.UserCommand, *instructions.ExposeCommand,
			*instructions.CmdCommand, *instructions.HealthCheckCommand,
			*instructions.EnvCommand, *instructions.ArgCommand, *instructions.StopSignalCommand:
			// Metadata only.
		default:
			return nil
		}
	}
	// Without an explicit Go build the copied file could be data.
	// Require its exact final path as an exec-form entry point.
	if rt.Binary == "" || (infer && entrypoint != rt.Binary) {
		return nil
	}
	return rt
}

// Inspect the last writer. setcap preserves executable bytes but changes the
// filesystem fingerprint. Only the last assignment survives.
func (rt *SourceRuntime) producesBinary(globals []instructions.ArgCommand, stage instructions.Stage, file string, infer bool) bool {
	for i := len(stage.Commands) - 1; i >= 0; i-- {
		switch c := stage.Commands[i].(type) {
		case *instructions.CopyCommand:
			if !infer || !plainCopy(c) || c.From != "" || c.DestPath != file ||
				strings.TrimPrefix(c.SourcePaths[0], "./") != path.Base(file) {
				return false
			}
			rt.Prebuilt = path.Base(file)
			return true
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
			dir, context, canMake := buildInputs(stage.Commands[:i])
			if replacesGoRoot(stage.Commands[:i], dir) {
				return false
			}
			rt.BuilderCommand = i
			if dir != "" {
				rt.WorkDir = path.Clean(dir)
			}
			if infer {
				// Don't evaluate Makefile recipes. Require a literal make target
				// matching the source path and check the final entry point above.
				if !canMake || !makeEnvironment(globals, stage.Commands[:i]) || len(commands) != 1 || len(last) != 2 || last[0] != "make" ||
					!plainName.MatchString(last[1]) || dir+last[1] != file {
					return false
				}
				rt.MakeTarget = last[1]
				return true
			}
			build, ok := goBuild(last)
			if !ok {
				return false
			}
			rt.Context = context && !build.skipVCS && !strings.HasSuffix(build.entry, ".go")
			if path.IsAbs(build.output) {
				return build.output == file
			}
			return dir != "" && dir+strings.TrimPrefix(build.output, "./") == file
		default:
			return false
		}
	}
	return false
}

// Directory COPY merges its contents into the destination, even after an
// earlier COPY of the checkout. The browser does not remap module roots.
func replacesGoRoot(commands []instructions.Command, dir string) bool {
	work := "/"
	root := path.Clean("/" + dir)
	for _, cmd := range commands {
		switch c := cmd.(type) {
		case *instructions.WorkdirCommand:
			work = c.Path
		case *instructions.CopyCommand:
			dest := c.DestPath
			if !path.IsAbs(dest) {
				dest = path.Join(work, dest)
			}
			if path.Clean(dest) == root {
				if c.From != "" {
					return true
				}
				for _, raw := range c.SourcePaths {
					src := path.Clean(raw)
					if src != "." && (src != path.Base(src) || path.Ext(src) == "" && src != "Makefile") {
						return true
					}
				}
			}
			if path.Clean(dest) == path.Join(root, "go.mod") &&
				(len(c.SourcePaths) != 1 || path.Clean(c.SourcePaths[0]) != "go.mod" || c.From != "") {
				return true
			}
		}
	}
	return false
}

// A context copy may precede WORKDIR. The browser separately checks
// .dockerignore before it supplies any Git metadata from that context.
func buildInputs(commands []instructions.Command) (dir string, context, canMake bool) {
	copies := map[string]bool{}
	var makefile, modules bool
	for _, command := range commands {
		switch c := command.(type) {
		case *instructions.WorkdirCommand:
			base := strings.TrimSuffix(c.Path, "/")
			if c.Path != "/" && !runtimePath(base) {
				return "", false, false
			}
			dir, makefile, modules = base+"/", false, false
		case *instructions.CopyCommand:
			if c.From != "" || !singleCopy(c) {
				continue
			}
			dest := strings.TrimSuffix(c.DestPath, "/")
			switch c.SourcePaths[0] {
			case ".", "./":
				if dest == "." {
					copies[dir] = true
				} else if c.DestPath == "/" || runtimePath(dest) {
					copies[dest+"/"] = true
				}
			case "Makefile", "./Makefile":
				makefile = dest == "." || c.DestPath == "Makefile" || c.DestPath == "./Makefile"
			}
		case *instructions.RunCommand:
			steps := buildCommands(c)
			if len(steps) == 1 && slices.Equal(steps[0], []string{"go", "mod", "download"}) {
				modules = true
			}
		}
	}
	return dir, copies[dir], makefile && modules
}

// A file or symlink cannot also serve as a directory for another output.
func conflictingPaths(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (rt *SourceRuntime) step(args []string) bool {
	if len(args) == 4 && args[0] == "ln" && (args[1] == "-sf" || args[1] == "-s") && args[2] == rt.Binary && runtimePath(args[3]) {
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
	// Package operations must be on the same side of COPY, before links.
	beforeCopy := rt.Binary == ""
	installed := rt.Upgrade || len(rt.Packages) != 0
	if len(rt.Links) != 0 || (installed && rt.InstallBeforeCopy != beforeCopy) {
		return false
	}
	if len(args) == 1 && args[0] == "update-ca-certificates" && !rt.UpdateCertificates && slices.Contains(rt.Packages, "ca-certificates") {
		rt.UpdateCertificates = true
		return true
	}
	if len(args) < 2 || args[0] != "apk" || len(rt.Packages) != 0 {
		return false
	}
	rt.InstallBeforeCopy = beforeCopy
	args = args[1:]
	if args[0] == "--no-cache" {
		args = args[1:]
		if len(args) == 0 {
			return false
		}
	}
	names := args[1:]
	if len(names) > 0 && names[0] == "--no-cache" {
		names = names[1:]
	}
	if args[0] == "upgrade" && len(names) == 0 && !rt.Upgrade {
		rt.Upgrade = true
		return true
	}
	if args[0] != "add" || len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !plainName.MatchString(name) {
			return false
		}
	}
	rt.Packages = names
	return true
}
