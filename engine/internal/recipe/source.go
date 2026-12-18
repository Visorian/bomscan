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
	Images  []string `json:"images"`
	GoEntry string   `json:"goEntry"`
	JSEntry string   `json:"jsEntry"`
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
	goEntries, jsEntries := entries{}, entries{}
	for _, stage := range stages {
		base, _, err := lex.ProcessWord(stage.BaseName, env)
		if err != nil {
			return nil, err
		}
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
		for _, cmd := range stage.Commands {
			argv := literalCommand(cmd)
			if len(argv) >= 2 && argv[0] == "go" && argv[1] == "build" {
				goEntries[goEntry(argv[2:])] = true
			}
			if len(argv) > 0 && (argv[0] == "npx" || argv[0] == "bunx") {
				argv = argv[1:]
			}
			if len(argv) > 0 && (argv[0] == "esbuild" || argv[0] == "./node_modules/.bin/esbuild") {
				jsEntries[jsEntry(argv[1:])] = true
			}
		}
	}
	return &SourceHints{Images: images, GoEntry: goEntries.only(), JSEntry: jsEntries.only()}, nil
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

// Only simple commands with fixed arguments have a known invocation.
// Use the JSON argument vector directly. Shell forms may have an environment prefix.
func literalCommand(cmd instructions.Command) []string {
	run, ok := cmd.(*instructions.RunCommand)
	if !ok || len(run.Files) > 0 {
		return nil
	}
	if !run.PrependShell {
		return run.CmdLine
	}
	line := strings.Join(run.CmdLine, " ")
	if strings.ContainsAny(line, "$`;&|<>()\n") {
		return nil
	}
	argv, err := shell.NewLex('\\').ProcessWords(line, nil)
	if err != nil {
		return nil
	}
	for len(argv) > 0 && assignment.MatchString(argv[0]) {
		argv = argv[1:]
	}
	return argv
}

func goEntry(args []string) string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flag, _, inline := strings.Cut(args[0], "=")
		args = args[1:]
		switch flag {
		case "-a", "-v", "-x", "-race", "-trimpath", "-buildvcs":
		case "-o", "-p", "-tags", "-ldflags", "-gcflags", "-asmflags", "-mod", "-installsuffix":
			if !inline {
				if len(args) == 0 {
					return ""
				}
				args = args[1:]
			}
		default:
			return ""
		}
	}
	if len(args) == 0 {
		return "."
	}
	arg := args[0]
	path := strings.TrimPrefix(arg, "./")
	if len(args) != 1 || !sourcePath.MatchString(path) || !fs.ValidPath(path) || strings.Contains(path, "...") {
		return ""
	}
	if arg == "." || strings.HasPrefix(arg, "./") || strings.HasSuffix(arg, ".go") {
		return arg
	}
	return ""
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
