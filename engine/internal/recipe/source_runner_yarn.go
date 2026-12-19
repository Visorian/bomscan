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

// RunnerYarn describes a final Node Alpine stage whose runtime dependencies
// come from a staged `yarn install --production --frozen-lockfile`.
type RunnerYarn struct {
	Base            string   `json:"base"`
	WorkDir         string   `json:"workdir"`
	APK             []string `json:"apk,omitempty"`
	Upgrade         bool     `json:"upgrade,omitempty"`
	RemoveNpm       bool     `json:"removeNpm,omitempty"`
	CopyPackageJSON bool     `json:"copyPackageJson,omitempty"`
}

var (
	digitsOnly  = regexp.MustCompile(`^\d+$`)
	yarnAssetRe = regexp.MustCompile(`^[a-zA-Z0-9_./+-]+$`)
)

func isYarnProductionStage(stage instructions.Stage, expectedNodeModules string) bool {
	if stage.Platform != "" || !alpineNode.MatchString(stage.BaseName) {
		return false
	}
	var workdir string
	var copiedPkg, copiedLock, installed bool
	for _, cmd := range stage.Commands {
		switch c := cmd.(type) {
		case *instructions.WorkdirCommand:
			dir := strings.TrimSuffix(c.Path, "/")
			if !runnerDir.MatchString(dir) || copiedPkg || copiedLock || installed {
				return false
			}
			workdir = dir
		case *instructions.CopyCommand:
			if c.From != "" || workdir == "" || installed || len(c.SourceContents) != 0 || c.Parents || len(c.ExcludePatterns) != 0 {
				return false
			}
			dest := path.Clean(c.DestPath)
			if dest != "." && dest != workdir {
				if len(c.SourcePaths) != 1 {
					return false
				}
				want := path.Base(c.SourcePaths[0])
				if dest != want && dest != path.Join(workdir, want) {
					return false
				}
			}
			for _, raw := range c.SourcePaths {
				src := strings.TrimPrefix(raw, "./")
				switch src {
				case "package.json":
					copiedPkg = true
				case "yarn.lock":
					copiedLock = true
				default:
					return false
				}
			}
		case *instructions.RunCommand:
			if !copiedPkg || !copiedLock || installed || !c.PrependShell || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || len(c.CmdLine) != 1 {
				return false
			}
			if !isYarnProductionInstallRun(c.CmdLine[0]) {
				return false
			}
			installed = true
		case *instructions.ArgCommand, *instructions.EnvCommand, *instructions.LabelCommand:
		default:
			return false
		}
	}
	return installed && workdir != "" && path.Clean(expectedNodeModules) == path.Join(workdir, "node_modules")
}

func isYarnProductionInstallRun(line string) bool {
	steps := strings.Split(line, "&&")
	if len(steps) == 0 || len(steps) > 2 {
		return false
	}
	first := strings.Fields(steps[0])
	if len(first) < 4 || first[0] != "yarn" || first[1] != "install" {
		return false
	}
	var prod, frozen bool
	for i := 2; i < len(first); i++ {
		tok := first[i]
		switch tok {
		case "--production", "--prod", "--production=true":
			prod = true
		case "--frozen-lockfile":
			frozen = true
		case "--non-interactive", "--no-progress", "--prefer-offline", "--ignore-scripts", "--silent":
		case "--network-timeout":
			if i+1 >= len(first) || !digitsOnly.MatchString(first[i+1]) {
				return false
			}
			i++
		default:
			if strings.HasPrefix(tok, "--network-timeout=") && digitsOnly.MatchString(strings.TrimPrefix(tok, "--network-timeout=")) {
				continue
			}
			return false
		}
	}
	if !prod || !frozen {
		return false
	}
	if len(steps) == 2 {
		second := strings.Fields(steps[1])
		if !slices.Equal(second, []string{"yarn", "cache", "clean"}) {
			return false
		}
	}
	return true
}

func isStageSafeForYarnRunnerAssets(stage instructions.Stage) bool {
	if !alpineNode.MatchString(stage.BaseName) {
		return false
	}
	var hasBuildScript bool
	for _, cmd := range stage.Commands {
		for _, argv := range buildCommands(cmd) {
			if buildScript(argv) != "" {
				hasBuildScript = true
			}
		}
	}
	return hasBuildScript
}

func resolveStageCopyDest(workdir, dest string) string {
	clean := strings.TrimSuffix(dest, "/")
	if clean == "." || clean == "" {
		return workdir
	}
	if path.IsAbs(clean) {
		return path.Clean(clean)
	}
	rel := strings.TrimPrefix(clean, "./")
	if !fs.ValidPath(rel) {
		return ""
	}
	return path.Join(workdir, rel)
}

func sourceRunnerYarn(lex *shell.Lex, globals []instructions.ArgCommand, stages []instructions.Stage) *RunnerYarn {
	last := len(stages) - 1
	stage := stages[last]
	recipe := Recipe{Stages: stages}
	if _, inherited := recipe.BaseStage(last); inherited || stage.Platform != "" || len(stage.Reset) != 0 || !alpineNode.MatchString(stage.BaseName) {
		return nil
	}
	plan := &RunnerYarn{Base: stage.BaseName}
	depsStage := -1
	for i, op := range stage.Commands {
		switch c := op.(type) {
		case *instructions.WorkdirCommand:
			dir := strings.TrimSuffix(c.Path, "/")
			if plan.WorkDir != "" || !runnerDir.MatchString(dir) {
				return nil
			}
			plan.WorkDir = dir
		case *instructions.RunCommand:
			if !c.PrependShell || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || len(c.CmdLine) != 1 {
				return nil
			}
			env := scriptEnv(lex, globals, stage.Commands[:i], scriptValues{})
			if !applyYarnRunnerRun(plan, c.CmdLine[0], env) {
				return nil
			}
		case *instructions.CopyCommand:
			if plan.WorkDir == "" || len(c.SourcePaths) != 1 || len(c.SourceContents) != 0 || c.Link || c.Parents || len(c.ExcludePatterns) != 0 {
				return nil
			}
			if c.Chown != "" && !staticChown.MatchString(c.Chown) {
				return nil
			}
			dest := resolveStageCopyDest(plan.WorkDir, c.DestPath)
			if dest == "" || !isSafeStaticDestination(dest) {
				return nil
			}
			if c.From == "" {
				src := strings.TrimPrefix(c.SourcePaths[0], "./")
				if !fs.ValidPath(src) || !sourcePath.MatchString(src) || strings.Contains(src, "node_modules") {
					return nil
				}
				if src == "package.json" {
					target := dest
					if strings.HasSuffix(c.DestPath, "/") || c.DestPath == "." || c.DestPath == "./" {
						target = path.Join(dest, "package.json")
					}
					if target != path.Join(plan.WorkDir, "package.json") {
						return nil
					}
					plan.CopyPackageJSON = true
					continue
				}
				if !staticLocalExt[strings.ToLower(path.Ext(path.Base(src)))] {
					return nil
				}
				continue
			}
			from, ok := recipe.StageIndex(c.From)
			if !ok || from >= last {
				return nil
			}
			src := path.Clean(c.SourcePaths[0])
			if !runtimePath(src) {
				return nil
			}
			base := path.Base(src)
			if base == "node_modules" {
				if depsStage != -1 || dest != path.Join(plan.WorkDir, "node_modules") || !isYarnProductionStage(stages[from], src) {
					return nil
				}
				depsStage = from
				continue
			}
			if slices.Contains(strings.Split(strings.TrimPrefix(src, "/"), "/"), "node_modules") {
				return nil
			}
			if base == "package.json" {
				target := dest
				if strings.HasSuffix(c.DestPath, "/") || c.DestPath == "." || c.DestPath == "./" {
					target = path.Join(dest, "package.json")
				}
				if target != path.Join(plan.WorkDir, "package.json") {
					return nil
				}
				plan.CopyPackageJSON = true
				continue
			}
			if !isStageSafeForYarnRunnerAssets(stages[from]) || !yarnAssetRe.MatchString(src) {
				return nil
			}
		case *instructions.EnvCommand, *instructions.ArgCommand, *instructions.LabelCommand, *instructions.MaintainerCommand,
			*instructions.UserCommand, *instructions.EntrypointCommand, *instructions.CmdCommand,
			*instructions.ExposeCommand, *instructions.HealthCheckCommand, *instructions.StopSignalCommand, *instructions.VolumeCommand:
		default:
			return nil
		}
	}
	if depsStage == -1 {
		return nil
	}
	return plan
}

func applyYarnRunnerRun(plan *RunnerYarn, line string, env scriptValues) bool {
	virtuals := map[string]bool{}
	for step := range strings.SplitSeq(line, "&&") {
		trimmed := expandPlainAccountEnv(strings.TrimSpace(step), env)
		if trimmed == "" {
			return false
		}
		if runnerSetup.MatchString(trimmed) || setcapReadlinkRe.MatchString(trimmed) {
			continue
		}
		args := strings.Fields(trimmed)
		if len(args) == 0 {
			return false
		}
		switch args[0] {
		case "apk":
			if !applyAPKCommand(args, &plan.APK, &plan.Upgrade, virtuals) {
				return false
			}
		case "rm":
			if len(args) < 3 || args[1] != "-rf" {
				return false
			}
			for _, name := range args[2:] {
				switch strings.TrimSuffix(name, "/") {
				case "/usr/local/lib/node_modules/npm":
					plan.RemoveNpm = true
				case "/usr/local/bin/npm", "/usr/local/bin/npx":
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	return len(virtuals) == 0
}
