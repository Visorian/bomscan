package recipe

import (
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// SourceHints contains external images and unambiguous source targets from a Dockerfile.
type SourceHints struct {
	Images        []string          `json:"images"`
	GoEntry       string            `json:"goEntry"`
	JSEntry       string            `json:"jsEntry"`
	Script        string            `json:"script,omitempty"`
	ScriptEnv     map[string]string `json:"scriptEnv,omitempty"`
	ScriptCopies  []ScriptCopy      `json:"scriptCopies,omitempty"`
	ScriptOutputs []string          `json:"scriptOutputs,omitempty"`
	Runtime       *SourceRuntime    `json:"runtime,omitempty"`
	GoDriver      *GoDriver         `json:"goDriver,omitempty"`
	ModuleOutput  string            `json:"moduleOutput,omitempty"`
	Runner        *RunnerPnpm       `json:"runner,omitempty"`
	RunnerYarn    *RunnerYarn       `json:"runnerYarn,omitempty"`
	StaticBase    string            `json:"staticBase,omitempty"`
	StaticAlpine  *StaticAlpine     `json:"staticAlpine,omitempty"`
	moduleRuntime *SourceRuntime
}

// InspectSource extracts build hints without executing shell commands or requiring
// the complete Dockerfile to be supported by the image builder.
func InspectSource(input io.Reader) (*SourceHints, error) {
	return InspectSourceWithVersion(input, "")
}

// InspectSourceWithVersion applies a caller-verified VERSION build argument to
// the Go scan command. An empty version preserves the Dockerfile default.
func InspectSourceWithVersion(input io.Reader, version string) (*SourceHints, error) {
	doc, err := parser.Parse(input)
	if err != nil {
		return nil, err
	}
	stages, args, err := instructions.Parse(doc.AST, nil)
	if err != nil {
		return nil, err
	}
	if len(stages) == 0 {
		return nil, fmt.Errorf("Dockerfile has no FROM instruction")
	}

	// Match the pilot's Linux/amd64 target. Some builds pass ARCH instead
	// of TARGETARCH. Infer it only when explicitly declared without a value.
	lex := shell.NewLex(doc.EscapeToken)
	env := scriptValues{"TARGETOS": "linux", "TARGETARCH": "amd64", "TARGETPLATFORM": "linux/amd64"}
	for _, cmd := range args {
		for _, arg := range cmd.Args {
			if arg.Value != nil {
				value, _, err := lex.ProcessWord(*arg.Value, env)
				if err != nil {
					return nil, err
				}
				env[arg.Key] = value
			} else if _, set := env[arg.Key]; !set && arg.Key == "ARCH" {
				env[arg.Key] = "amd64"
			}
		}
	}
	images := []string{}
	aliases := map[string]bool{}
	seen := map[string]bool{}
	goEntries, jsEntries, scripts := entries{}, entries{}, entries{}
	goBuilds, scriptRuns, scriptStage := 0, 0, 0
	var beforeScript []instructions.Command
	for i, stage := range stages {
		base, _, err := lex.ProcessWord(stage.BaseName, env)
		if err != nil {
			return nil, err
		}
		stages[i].BaseName = base
		if base != "scratch" && !aliases[strings.ToLower(base)] && !seen[base] {
			if _, err := name.ParseReference(base); err != nil {
				return nil, fmt.Errorf("invalid Dockerfile base %q: %w", stage.BaseName, err)
			}
			images = append(images, base)
			seen[base] = true
		}
		if stage.Name != "" {
			if aliases[stage.Name] {
				return nil, fmt.Errorf("duplicate stage name %q", stage.Name)
			}
			aliases[stage.Name] = true
		}
		for j, cmd := range stage.Commands {
			for _, argv := range buildCommands(cmd) {
				if build, ok := goBuild(argv); ok {
					goEntries[build.entry] = true
					goBuilds++
				}
				if script := buildScript(argv); script != "" {
					scripts[script] = true
					scriptRuns++
					scriptStage = i
					beforeScript = stage.Commands[:j]
				}
				if len(argv) > 0 && (argv[0] == "npx" || argv[0] == "bunx") {
					argv = argv[1:]
				}
				if len(argv) > 0 && (argv[0] == "esbuild" || argv[0] == "./node_modules/.bin/esbuild") {
					jsEntries[jsEntry(argv[1:])] = true
				}
			}
		}
	}
	hints := &SourceHints{Images: images, GoEntry: goEntries.only(), JSEntry: jsEntries.only(), Script: scripts.only()}
	hints.Runner = sourceRunner(lex, args, stages)
	if hints.Runner == nil {
		hints.RunnerYarn = sourceRunnerYarn(lex, args, stages)
	}
	if scriptRuns == 1 && goBuilds == 0 {
		hints.StaticBase = staticBase(stages, scriptStage)
		if hints.StaticBase == "" {
			hints.StaticAlpine = staticAlpine(lex, args, stages, scriptStage)
		}
	}
	if scriptRuns == 1 {
		hints.ScriptEnv = scriptEnv(lex, args, beforeScript, scriptValues{})
		dir, copies := scriptCopies(beforeScript)
		hints.ScriptCopies = copies
		hints.ScriptOutputs = scriptOutputs(stages, scriptStage, dir)
	}
	if goBuilds == 0 && len(stages) == 1 {
		hints.Runtime = directRuntime(lex, args, stages[0])
	} else if goBuilds == 0 || (goBuilds == 1 && hints.GoEntry != "") {
		hints.Runtime = sourceRuntime(args, stages, goBuilds == 0)
		if rt := hints.Runtime; rt != nil && goBuilds == 1 {
			// A derived stage can inherit GOFLAGS or a custom shell.
			recipe := Recipe{Stages: stages}
			if _, inherited := recipe.BaseStage(rt.BuilderStage); !inherited {
				rt.BuildArgs = scanGoArgs(lex, args, stages[rt.BuilderStage], rt.BuilderCommand, version)
			}
		}
	}
	if hints.Runtime == nil && len(stages) > 1 && goBuilds <= 1 {
		hints.inventoryRuntime(lex, args, stages, version)
	}
	return hints, nil
}

// A second candidate, including a build whose target is unclear, rules out auto-selection.
type entries map[string]bool

func (e entries) only() string {
	if len(e) == 1 {
		for item := range e {
			return item
		}
	}
	return ""
}

var (
	assignment  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*=`)
	sourcePath  = regexp.MustCompile(`^[a-zA-Z0-9_@.][a-zA-Z0-9_@./-]*$`)
	script      = regexp.MustCompile(`\.[cm]?[jt]sx?$`)
	declaration = regexp.MustCompile(`\.d\.[cm]?ts$`)
)

func singleCopy(c *instructions.CopyCommand) bool {
	return len(c.SourcePaths) == 1 && len(c.SourceContents) == 0 && c.Chmod == "" && c.Chown == "" &&
		!c.Link && !c.Parents && len(c.ExcludePatterns) == 0
}

// Inspect only plain invocations or && chains. Keep variable references literal:
// a quoted linker flag can mention a version, but dynamic paths never match.
func buildCommands(cmd instructions.Command) [][]string {
	run, ok := cmd.(*instructions.RunCommand)
	if !ok || len(run.Files) > 0 {
		return nil
	}
	if !run.PrependShell {
		return [][]string{run.CmdLine}
	}
	line := strings.Join(run.CmdLine, " ")
	if strings.ContainsAny(line, "`;|()#\\<\n") {
		return nil
	}
	lex := shell.NewLex('\\')
	lex.SkipUnsetEnv = true
	var commands [][]string
	for part := range strings.SplitSeq(line, "&&") {
		if strings.Contains(part, "&") {
			return nil
		}
		argv, err := lex.ProcessWords(part, shell.EnvsFromSlice(nil))
		if err != nil {
			return nil
		}
		for len(argv) > 0 && assignment.MatchString(argv[0]) {
			argv = argv[1:]
		}
		if len(argv) == 0 || argv[0] == "cd" || argv[0] == "pushd" || argv[0] == "popd" {
			return nil
		}
		commands = append(commands, argv)
	}
	return commands
}

var scriptName = regexp.MustCompile(`^(build|package|bundle|compile|assemble)(:[a-zA-Z0-9_.-]+)*$`)

func buildScript(argv []string) string {
	if len(argv) < 2 {
		return ""
	}
	switch argv[0] {
	case "npm", "pnpm", "yarn", "bun":
		if len(argv) == 3 && argv[1] == "run" && scriptName.MatchString(argv[2]) {
			return argv[2]
		}
		if len(argv) == 2 && (argv[0] == "pnpm" || argv[0] == "yarn") && scriptName.MatchString(argv[1]) {
			return argv[1]
		}
	}
	return ""
}

type goCommand struct {
	entry, output string
	skipVCS       bool
	unsupported   bool // Valid for target discovery, outside the scan-only flag set.
}

func goBuild(argv []string) (goCommand, bool) {
	if len(argv) < 2 || (argv[0] != "go" && argv[0] != "xx-go") || argv[1] != "build" {
		return goCommand{}, false
	}
	var cmd goCommand
	args := argv[2:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flag, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		switch flag {
		case "-a", "-v", "-x", "-race", "-trimpath":
		case "-buildvcs":
			cmd.skipVCS = false
			if value != "" && value != "auto" {
				enabled, err := strconv.ParseBool(value)
				if err != nil {
					return goCommand{}, true
				}
				cmd.skipVCS = !enabled
			}
		case "-o", "-p", "-tags", "-ldflags", "-gcflags", "-asmflags", "-mod", "-installsuffix":
			if !inline {
				if len(args) == 0 {
					return goCommand{}, true
				}
				value, args = args[0], args[1:]
			}
			if flag == "-o" {
				if cmd.output != "" {
					return goCommand{}, true
				}
				cmd.output = value
			}
		default:
			return goCommand{}, true
		}
		if !scanGoFlag(flag, value, inline) {
			cmd.unsupported = true
		}
	}
	if len(args) == 0 {
		cmd.entry = "."
		return cmd, true
	}
	arg := args[0]
	path := strings.TrimPrefix(arg, "./")
	if len(args) != 1 || !sourcePath.MatchString(path) || !fs.ValidPath(path) || strings.Contains(path, "...") {
		return goCommand{}, true
	}
	if arg == "." || strings.HasPrefix(arg, "./") || strings.HasSuffix(arg, ".go") {
		cmd.entry = arg
		return cmd, true
	}
	return goCommand{}, true
}

func jsEntry(args []string) string {
	entry := ""
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			continue
		}
		path := strings.TrimPrefix(arg, "./")
		if entry != "" || !sourcePath.MatchString(path) || !fs.ValidPath(path) || !script.MatchString(path) || declaration.MatchString(path) {
			return ""
		}
		entry = path
	}
	return entry
}
