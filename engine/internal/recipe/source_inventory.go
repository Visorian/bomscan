package recipe

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// The package-only path still needs evidence for one executable: an explicit
// entrypoint, its exact COPY, and a matching build in that COPY's source stage.
// It cannot reconstruct a complete filesystem or run post-build scripts.
func (h *SourceHints) inventoryRuntime(lex *shell.Lex, globals []instructions.ArgCommand, stages []instructions.Stage, version string) {
	last := len(stages) - 1
	final := stages[last]
	recipe := Recipe{Stages: stages}
	if _, inherited := recipe.BaseStage(last); inherited || final.Platform != "" || len(final.Reset) != 0 ||
		(final.BaseName != "scratch" && !alpineRuntime.MatchString(final.BaseName) && !debianSlim.MatchString(final.BaseName)) {
		return
	}
	var entry, wrapper, command string
	for _, cmd := range final.Commands {
		if c, ok := cmd.(*instructions.CmdCommand); ok && final.BaseName == "scratch" {
			// Only the last CMD applies. A shell-form CMD has no verified path.
			command = ""
			if !c.PrependShell && len(c.CmdLine) > 0 {
				command = c.CmdLine[0]
			}
		}
		if c, ok := cmd.(*instructions.EntrypointCommand); ok {
			if entry != "" || c.PrependShell || len(c.CmdLine) == 0 || c.CmdLine[0] == "" {
				return
			}
			entry = c.CmdLine[0]
			if len(c.CmdLine) > 1 && strings.HasSuffix(entry, ".sh") {
				if len(c.CmdLine) != 2 || !runtimePath(entry) || !runtimePath(c.CmdLine[1]) {
					return
				}
				wrapper, entry = entry, c.CmdLine[1]
			}
		}
	}
	if entry == "" && runtimePath(command) {
		entry = command
	}
	if !runtimePath(entry) && !plainName.MatchString(entry) {
		return
	}
	rt := &SourceRuntime{InventoryOnly: true, Base: final.BaseName, Packages: []string{}, Links: []SourceLink{}}
	dir := "/"
	var source string
	var extra []ScriptCopy
	builder := -1
	for i, cmd := range final.Commands {
		switch c := cmd.(type) {
		case *instructions.CopyCommand:
			index, ok := recipe.StageIndex(c.From)
			if c.Chmod == "755" || c.Chmod == "0755" {
				cc := *c
				cc.Chmod = ""
				c = &cc
			}
			if !ok || index >= last || (builder != -1 && builder != index) || !singleCopy(c) {
				return
			}
			builder = index
			src := c.SourcePaths[0]
			if strings.Contains(src, "$") {
				env := scriptEnv(lex, globals, final.Commands[:i], scriptValues{"TARGETARCH": "amd64"})
				src = expandArch(src, env)
			}
			if !runtimePath(src) {
				return
			}
			dest, directory := copyDestination(dir, c.DestPath)
			if dest == "" {
				return
			}
			target := dest
			if directory {
				target = path.Join(dest, path.Base(src))
			}
			if target == entry || (path.Base(target) == entry && slices.Contains([]string{"/bin", "/usr/bin", "/usr/local/bin"}, path.Dir(target))) {
				if source != "" {
					return
				}
				source, rt.Binary = src, target
			} else {
				if directory && src == target && src == "/etc/ssl/certs/ca-certificates.crt" {
					dest = target
				}
				extra = append(extra, ScriptCopy{Source: src, Path: dest})
			}
		case *instructions.WorkdirCommand:
			dir = strings.TrimSuffix(c.Path, "/")
			if !runtimePath(dir) {
				return
			}
		case *instructions.RunCommand:
			if debianSlim.MatchString(rt.Base) {
				return
			}
			if wrapper != "" && c.PrependShell && len(c.FlagsUsed) == 0 && len(c.Files) == 0 && slices.Equal(c.CmdLine, []string{"chmod 755 " + wrapper}) {
				continue
			}
			if rt.Base == "scratch" {
				return
			}
			env := scriptEnv(lex, globals, final.Commands[:i], scriptValues{"TARGETOS": "linux", "TARGETARCH": "amd64", "TARGETPLATFORM": "linux/amd64"})
			saved := *rt
			saved.Packages = slices.Clone(rt.Packages)
			saved.Links = slices.Clone(rt.Links)
			saved.Downloads = slices.Clone(rt.Downloads)
			if !rt.inventoryStep(c, dir, env) {
				*rt = saved
				if !rt.applyInventoryExtendedRun(c, dir, env) {
					return
				}
			}
		case *instructions.VolumeCommand:
			for _, volume := range c.Volumes {
				if !runtimePath(volume) || !runtimePath(entry) || conflictingPaths(volume, entry) || (wrapper != "" && conflictingPaths(volume, wrapper)) {
					return
				}
			}
		case *instructions.EnvCommand:
			for _, kv := range c.Env {
				if kv.Key == "PATH" && plainName.MatchString(entry) {
					return
				}
			}
		case *instructions.EntrypointCommand, *instructions.CmdCommand, *instructions.UserCommand, *instructions.ExposeCommand,
			*instructions.HealthCheckCommand, *instructions.LabelCommand, *instructions.MaintainerCommand,
			*instructions.ArgCommand, *instructions.StopSignalCommand:
		default:
			return
		}
	}
	if source == "" {
		return
	}
	if _, inherited := recipe.BaseStage(builder); inherited {
		return
	}
	stage := stages[builder]
	rt.Builder, rt.BuilderStage = stage.BaseName, builder
	driver := rt.conditionalDriver(lex, globals, stage, source)
	var goEntry string
	if driver == nil {
		var ok bool
		goEntry, ok = rt.inventoryBuild(lex, globals, stage, source, version)
		if !ok || wrapper != "" || (h.GoEntry != "" && h.GoEntry != goEntry) {
			return
		}
	}
	for i, copy := range extra {
		if !runtimePath(copy.Path) || conflictingPaths(rt.Binary, copy.Path) {
			return
		}
		for _, other := range extra[:i] {
			if conflictingPaths(copy.Path, other.Path) {
				return
			}
		}
		switch {
		case copy.Path == wrapper && strings.HasPrefix(copy.Source, rt.WorkDir+"/") && strings.HasSuffix(copy.Source, ".sh"):
			rt.Files = append(rt.Files, ScriptCopy{Source: strings.TrimPrefix(copy.Source, rt.WorkDir+"/"), Path: copy.Path})
			wrapper = ""
		case copy.Source == rt.WorkDir && rt.Context && rt.CopyContext == "" && strings.HasPrefix(source, rt.WorkDir+"/"):
			rt.CopyContext = copy.Path
			rt.CopyBinary = path.Join(copy.Path, strings.TrimPrefix(source, rt.WorkDir+"/"))
		case copy.Source == copy.Path && (copy.Source == "/etc/ssl/certs/ca-certificates.crt" || copy.Source == "/usr/share/zoneinfo"):
		case copy.Source == copy.Path && rt.Base == "scratch" && (copy.Source == "/tmp" || createdDirectory(stage, copy.Source)):
		case strings.HasPrefix(copy.Source, rt.WorkDir+"/") && rt.Context && strings.HasSuffix(copy.Source, ".yaml") && path.Base(copy.Path) == path.Base(copy.Source):
			rt.Files = append(rt.Files, ScriptCopy{Source: strings.TrimPrefix(copy.Source, rt.WorkDir+"/"), Path: copy.Path})
		default:
			return
		}
	}
	if wrapper != "" {
		return
	}
	for _, dl := range rt.Downloads {
		if conflictingPaths(rt.Binary, dl.Path) || (rt.CopyContext != "" && conflictingPaths(rt.CopyContext, dl.Path)) {
			return
		}
		for _, copy := range extra {
			if conflictingPaths(copy.Path, dl.Path) {
				return
			}
		}
		for _, link := range rt.Links {
			if conflictingPaths(link.Path, dl.Path) {
				return
			}
		}
	}
	if rt.Context && alpineGo.MatchString(stage.BaseName) {
		rt.Context = installsGit(stage.Commands[:rt.BuilderCommand])
	}
	if driver != nil {
		h.GoDriver = driver
		return
	}
	// At the module root, go build derives the binary name from the
	// module path even when the COPY source happens to match WORKDIR.
	if rt.ImplicitOutput && goEntry == "." {
		h.ModuleOutput, h.moduleRuntime = path.Base(source), rt
		return
	}
	h.Runtime, h.GoEntry = rt, goEntry
}

// The official Alpine Go builders omit Git. A copied .git directory alone
// cannot supply VCS metadata to go build in these images.
func installsGit(commands []instructions.Command) bool {
	installed := false
	for _, cmd := range commands {
		for _, args := range buildCommands(cmd) {
			if len(args) < 3 || args[0] != "apk" {
				continue
			}
			args = args[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "-") {
				args = args[1:]
			}
			if len(args) > 1 && (args[0] == "add" || args[0] == "del") && slices.Contains(args[1:], "git") {
				installed = args[0] == "add"
			}
		}
	}
	return installed
}

func copyDestination(dir, dest string) (string, bool) {
	if dest == "/" {
		return "/", true
	}
	if dest == "." || dest == "./" {
		return dir, true
	}
	p := strings.TrimSuffix(dest, "/")
	if !path.IsAbs(p) {
		p = strings.TrimPrefix(p, "./")
		if !fs.ValidPath(p) {
			return "", false
		}
		p = path.Join(dir, p)
	}
	if !runtimePath(p) {
		return "", false
	}
	return p, strings.HasSuffix(dest, "/")
}

var (
	debianSlim    = regexp.MustCompile(`^debian:[a-z]+-slim$`)
	officialGo    = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?golang:[\w.-]+(?:@sha256:[a-f0-9]{64})?$`)
	banner        = regexp.MustCompile(`^echo +"[\w *.-]+"$`)
	alpineGo      = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?golang:(?:[\w.-]+-)?alpine(?:\d+\.\d+)?(?:@sha256:[a-f0-9]{64})?$`)
	alpineRuntime = regexp.MustCompile(`^alpine(?::[\w.-]+)?(?:@sha256:[a-f0-9]{64})?$`)
	accountStep   = regexp.MustCompile(`^(?:set -[eux]+|(?:adduser|addgroup) [-\w ./]+|chown -R [\w-]+:[\w-]+ /[\w./-]+)$`)
	profileStep   = regexp.MustCompile(`^echo "alias [\w-]+=[\w-]+" >> ~/\.profile$`)
	localCheck    = regexp.MustCompile(`^\./(?:[\w-]+/)*(?:acceptance|check|test)(?:[-_][\w-]+)?\.sh$`)
	crossBuild    = regexp.MustCompile(`^cd +([\w./-]+) +&& +(xx-go +build(?: +[^&]+)?) +&& +xx-verify +([\w.-]+)$`)
)

func (rt *SourceRuntime) inventoryStep(c *instructions.RunCommand, dir string, env scriptValues) bool {
	if !c.PrependShell || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || len(c.CmdLine) != 1 {
		return false
	}
	for step := range strings.SplitSeq(c.CmdLine[0], "&&") {
		for part := range strings.SplitSeq(step, ";") {
			line := strings.TrimSpace(part)
			if banner.MatchString(line) || line == `echo "user_allow_other" >> /etc/fuse.conf` {
				continue
			}
			if strings.HasPrefix(line, "adduser ") || strings.HasPrefix(line, "addgroup ") {
				for key, val := range env {
					if plainName.MatchString(val) {
						line = strings.ReplaceAll(line, `"${`+key+`}"`, val)
					}
				}
			}
			if accountStep.MatchString(line) {
				if strings.HasPrefix(line, "chown ") && !strings.HasSuffix(line, " "+dir) {
					return false
				}
				continue
			}
			if profileStep.MatchString(line) || line == "apk update" {
				continue
			}
			args := strings.Fields(line)
			if len(args) > 4 && slices.Equal(args[:4], []string{"apk", "add", "--no-cache", "-U"}) {
				args = slices.Delete(args, 3, 4)
			}
			if !rt.step(args) {
				return false
			}
		}
	}
	return true
}

func createdDirectory(stage instructions.Stage, name string) bool {
	for _, cmd := range stage.Commands {
		steps := buildCommands(cmd)
		if len(steps) == 1 && slices.Equal(steps[0], []string{"mkdir", name}) {
			return true
		}
	}
	return false
}

func inventoryMounts(run *instructions.RunCommand) bool {
	if len(run.FlagsUsed) == 0 {
		return true
	}
	if run.Expand(func(s string) (string, error) { return s, nil }) != nil || ValidateMounts(run) != nil {
		return false
	}
	for _, flag := range run.FlagsUsed {
		if flag != "mount" {
			return false
		}
	}
	for _, mount := range instructions.GetMounts(run) {
		if mount.Type != instructions.MountTypeCache || (mount.Target != "/go/pkg/mod" && mount.Target != "/root/.cache/go-build") {
			return false
		}
	}
	return true
}

// A selective builder copy is usable only when the repository module stays
// at the root and every selected file retains its checkout-relative path.
func inventorySources(commands []instructions.Command, dir string) []string {
	var paths, generated []string
	var work, module bool
	for _, cmd := range commands {
		switch c := cmd.(type) {
		case *instructions.WorkdirCommand:
			if work || strings.TrimSuffix(c.Path, "/")+"/" != dir {
				return nil
			}
			work = true
		case *instructions.CopyCommand:
			if !work || len(c.SourceContents) != 0 || c.Parents || len(c.ExcludePatterns) != 0 {
				return nil
			}
			dest := path.Clean(c.DestPath)
			if c.From != "" {
				// Omit generated asset trees only outside the selected sources.
				if dest == "." || !fs.ValidPath(dest) || !sourcePath.MatchString(dest) {
					return nil
				}
				generated = append(generated, dest)
				continue
			}
			for _, raw := range c.SourcePaths {
				src := strings.TrimPrefix(raw, "./")
				if src == "go.*" && dest == "." {
					paths = append(paths, "go.mod", "go.sum", "go.work", "go.work.sum")
					module = true
					continue
				}
				if !fs.ValidPath(src) || src == "." || !sourcePath.MatchString(src) ||
					(dest != src && (dest != "." || path.Base(src) != src || (path.Ext(src) == "" && src != "Makefile"))) {
					return nil
				}
				module = module || src == "go.mod"
				paths = append(paths, src)
			}
		}
	}
	if !module {
		return nil
	}
	for _, out := range generated {
		for _, src := range paths {
			if conflictingPaths(src, out) {
				return nil
			}
		}
	}
	return paths
}

func makeEnvironment(globals []instructions.ArgCommand, commands []instructions.Command) bool {
	var targetOS, targetArch bool
	for _, cmd := range commands {
		switch c := cmd.(type) {
		case *instructions.ShellCommand:
			return false
		case *instructions.ArgCommand:
			for _, arg := range c.Args {
				if arg.Key == "CGO_ENABLED" && arg.Value != nil && *arg.Value == "0" {
					continue
				}
				// Redeclaring a global ARG in the build stage exports its
				// default, which takes precedence over a Make ?= assignment.
				for _, declaration := range globals {
					for _, inherited := range declaration.Args {
						if inherited.Key == arg.Key && inherited.Value != nil {
							return false
						}
					}
				}
				if arg.Value != nil || strings.HasPrefix(arg.Key, "GO") || strings.HasPrefix(arg.Key, "CGO_") || arg.Key == "MAKEFLAGS" {
					return false
				}
				if arg.Key == "TARGETOS" {
					targetOS = true
				} else if arg.Key == "TARGETARCH" {
					targetArch = true
				}
			}
		case *instructions.EnvCommand:
			for _, pair := range c.Env {
				switch pair.Key {
				case "GO111MODULE":
					if pair.Value != "on" {
						return false
					}
				case "CGO_ENABLED":
					if pair.Value != "0" {
						return false
					}
				case "GOOS":
					if pair.Value != "linux" && (!targetOS || (pair.Value != "$TARGETOS" && pair.Value != "${TARGETOS}")) {
						return false
					}
				case "GOARCH":
					if pair.Value != "amd64" && (!targetArch || (pair.Value != "$TARGETARCH" && pair.Value != "${TARGETARCH}")) {
						return false
					}
				default:
					// Any exported value can override a Make ?= default.
					return false
				}
			}
		}
	}
	return true
}

func (rt *SourceRuntime) inventoryBuild(lex *shell.Lex, globals []instructions.ArgCommand, stage instructions.Stage, source, version string) (string, bool) {
	for i := len(stage.Commands) - 1; i >= 0; i-- {
		run, ok := stage.Commands[i].(*instructions.RunCommand)
		if !ok || !run.PrependShell || len(run.CmdLine) != 1 || len(run.Files) != 0 || !inventoryMounts(run) {
			return "", false
		}
		line := strings.TrimSpace(run.CmdLine[0])
		if first, last, ok := strings.Cut(line, "&&"); ok && banner.MatchString(strings.TrimSpace(first)) {
			line = strings.TrimSpace(last)
		}
		if first, last, ok := strings.Cut(line, "&&"); ok && isMakeToolInstall(strings.TrimSpace(first)) {
			rest := strings.TrimSpace(last)
			if rest == "make" || strings.HasPrefix(rest, "make ") {
				line = rest
			}
		}
		words := strings.Fields(line)
		if len(words) == 2 && words[0] == "mkdir" && runtimePath(words[1]) && !conflictingPaths(source, words[1]) {
			continue
		}
		if localCheck.MatchString(line) && rt.CheckScript == "" {
			rt.CheckScript = strings.TrimPrefix(line, "./")
			continue
		}
		inputs := stage.Commands[:i]
		if officialGo.MatchString(stage.BaseName) {
			// Relative copies use the image's WORKDIR until the first
			// Dockerfile WORKDIR, including when checking root overlays.
			inputs = append([]instructions.Command{&instructions.WorkdirCommand{Path: "/go"}}, inputs...)
		}
		dir, context, _ := buildInputs(inputs)
		if dir == "" || dir == "/" || replacesGoRoot(inputs, dir) {
			return "", false
		}
		if line == "./"+path.Base(source)+" version" && source == dir+path.Base(source) && rt.CheckScript == "" {
			rt.CheckScript = line
			continue
		}
		rt.BuilderCommand, rt.WorkDir, rt.Context = i, path.Clean(dir), context
		if len(words) == 3 && words[0] == "VERSION=${VERSION}" && words[1] == "make" && strings.HasSuffix(words[2], ".$ARCH") {
			env := scriptEnv(lex, globals, stage.Commands[:i], scriptValues{"ARCH": "amd64"})
			if env["ARCH"] != "amd64" || env["VERSION"] != "" {
				return "", false
			}
			words = []string{"make", strings.TrimSuffix(words[2], "$ARCH") + "amd64"}
		}
		if line == "make" && source == dir+path.Base(source) {
			env := scriptEnv(lex, globals, stage.Commands[:i], scriptValues{})
			if env["CGO_ENABLED"] != "0" {
				return "", false
			}
			words = []string{"make", path.Base(source)}
			rt.DefaultMake, rt.ImplicitOutput = true, true
		}
		if len(words) == 2 && words[0] == "make" && plainName.MatchString(words[1]) && strings.HasPrefix(source, dir) {
			if !makeEnvironment(globals, stage.Commands[:i]) {
				return "", false
			}
			if !context {
				rt.SourcePaths = inventorySources(stage.Commands[:i], dir)
				if !slices.Contains(rt.SourcePaths, "Makefile") {
					return "", false
				}
			}
			rt.MakeTarget, rt.MakeOutput = words[1], strings.TrimPrefix(source, dir)
			return "", true
		}
		var subdir string
		if m := crossBuild.FindStringSubmatch(line); m != nil {
			subdir = strings.TrimPrefix(m[1], "./")
			if !context || !fs.ValidPath(subdir) || path.Base(source) != m[3] {
				return "", false
			}
			// Only the middle step selects packages. The two outer steps
			// constrain its working directory and resulting executable.
			step := *run
			step.CmdLine = []string{strings.TrimSpace(m[2])}
			stage.Commands = slices.Clone(stage.Commands)
			stage.Commands[i] = &step
		}
		args := scanGoArgs(lex, globals, stage, i, version)
		build, ok := goBuild(append([]string{"go"}, args...))
		if !ok || build.entry == "" || build.unsupported {
			return "", false
		}
		rt.Context = context && !build.skipVCS && !strings.HasSuffix(build.entry, ".go")
		if !context {
			rt.SourcePaths = inventorySources(stage.Commands[:i], dir)
			if len(rt.SourcePaths) == 0 {
				return "", false
			}
		}
		if build.output == "" {
			if !context || build.entry != "." || path.Dir(source) != path.Join(dir, subdir) || (subdir != "" && path.Base(source) != path.Base(subdir)) {
				return "", false
			}
			if args[len(args)-1] == "." {
				args = args[:len(args)-1]
			}
			if subdir != "" {
				build.entry = "./" + subdir
			}
			rt.ImplicitOutput = true
			args = append(args, "-o", source, build.entry)
		} else if subdir != "" || (build.output != source && dir+strings.TrimPrefix(build.output, "./") != source) {
			return "", false
		}
		rt.BuildArgs = args
		return build.entry, true
	}
	return "", false
}
