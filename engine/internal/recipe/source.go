package recipe

import (
	"fmt"
	"io"
	"io/fs"
	"regexp"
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
}

// InspectSource extracts build hints without executing shell commands or requiring
// the complete Dockerfile to be supported by the image builder.
func InspectSource(input io.Reader) (*SourceHints, error) {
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

	// Only ARG before the first FROM sets defaults for stage bases.
	lex := shell.NewLex(doc.EscapeToken)
	var defaults []string
	for _, cmd := range args {
		for _, arg := range cmd.Args {
			if arg.Value != nil {
				value, _, err := lex.ProcessWord(*arg.Value, shell.EnvsFromSlice(defaults))
				if err != nil {
					return nil, err
				}
				defaults = append(defaults, arg.Key+"="+value)
			}
		}
	}
	env := shell.EnvsFromSlice(defaults)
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
				if entry, _, ok := goBuild(argv); ok {
					goEntries[entry] = true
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
	if scriptRuns == 1 {
		hints.ScriptEnv = scriptEnv(lex, args, beforeScript, scriptValues{})
		dir, copies := scriptCopies(beforeScript)
		hints.ScriptCopies = copies
		hints.ScriptOutputs = scriptOutputs(stages, scriptStage, dir)
	}
	if goBuilds == 0 && len(stages) == 1 {
		hints.Runtime = directRuntime(lex, args, stages[0])
	} else if goBuilds == 0 || (goBuilds == 1 && hints.GoEntry != "") {
		hints.Runtime = sourceRuntime(stages, goBuilds == 0)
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

func goBuild(argv []string) (entry, output string, recognized bool) {
	if len(argv) < 2 || argv[0] != "go" || argv[1] != "build" {
		return "", "", false
	}
	args := argv[2:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flag, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		switch flag {
		case "-a", "-v", "-x", "-race", "-trimpath", "-buildvcs":
		case "-o", "-p", "-tags", "-ldflags", "-gcflags", "-asmflags", "-mod", "-installsuffix":
			if !inline {
				if len(args) == 0 {
					return "", "", true
				}
				value, args = args[0], args[1:]
			}
			if flag == "-o" {
				if output != "" {
					return "", "", true
				}
				output = value
			}
		default:
			return "", "", true
		}
	}
	if len(args) == 0 {
		return ".", output, true
	}
	arg := args[0]
	path := strings.TrimPrefix(arg, "./")
	if len(args) != 1 || !sourcePath.MatchString(path) || !fs.ValidPath(path) || strings.Contains(path, "...") {
		return "", "", true
	}
	if arg == "." || strings.HasPrefix(arg, "./") || strings.HasSuffix(arg, ".go") {
		return arg, output, true
	}
	return "", "", true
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
