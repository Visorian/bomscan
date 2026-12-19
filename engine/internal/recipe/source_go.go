package recipe

import (
	"maps"
	"regexp"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

var (
	goTags        = regexp.MustCompile(`^[\w.]+(?:[, ]+[\w.]+)*$`)
	goLinkerFlags = regexp.MustCompile(`^[\w./:@=,+ '-]+$`)
)

// Target discovery accepts more flags than the browser can reproduce. In
// particular, never forward an arbitrary Go flag or file to go list.
func scanGoFlag(flag, value string, inline bool) bool {
	switch flag {
	case "-a", "-trimpath":
		return !inline
	case "-buildvcs":
		return value == "false"
	case "-mod":
		return value == "readonly"
	case "-installsuffix":
		return value == "cgo"
	case "-tags":
		return goTags.MatchString(value)
	case "-ldflags":
		return goLinkerFlags.MatchString(value)
	case "-o":
		return value != ""
	}
	return false
}

// scanGoArgs runs only after producesBinary matched the literal output and
// buildCommands established a simple final invocation. Re-read that invocation
// with its assignments and quoting intact. Never pass the preceding shell
// steps or environment to the Go shim.
func scanGoArgs(lex *shell.Lex, globals []instructions.ArgCommand, stage instructions.Stage, index int, version string) []string {
	switch stage.Platform {
	case "", "linux/amd64", "$BUILDPLATFORM", "${BUILDPLATFORM}", "$TARGETPLATFORM", "${TARGETPLATFORM}":
	default:
		return nil
	}
	if version != "" && !plainName.MatchString(version) {
		return nil
	}
	target := scriptValues{"TARGETOS": "linux", "TARGETARCH": "amd64", "TARGETPLATFORM": "linux/amd64"}
	before := stage.Commands[:index]
	env := scriptEnvWithVersion(lex, globals, before, maps.Clone(target), version)
	var cgo bool
	for _, cmd := range before {
		switch c := cmd.(type) {
		case *instructions.ArgCommand:
			for _, arg := range c.Args {
				if arg.Key == "CGO_ENABLED" && arg.Value != nil {
					cgo = true
				}
			}
		case *instructions.ShellCommand:
			return nil
		case *instructions.EnvCommand:
			for _, pair := range c.Env {
				if _, resolved := env[pair.Key]; !resolved {
					return nil
				}
				if pair.Key == "CGO_ENABLED" {
					cgo = true
				}
			}
		}
	}
	for key, value := range env {
		switch key {
		case "GOFLAGS", "GOEXPERIMENT", "GOAMD64", "GOWORK", "GO111MODULE", "GOTOOLCHAIN":
			return nil
		case "GOOS", "GOARCH":
			if value == "" {
				return nil
			}
		case "TARGETPLATFORM", "TARGETARCH", "TARGETOS":
			if value != target[key] {
				return nil
			}
		}
	}
	argv := goInvocation(stage.Commands[index].(*instructions.RunCommand), env)
	for len(argv) > 0 && assignment.MatchString(argv[0]) {
		key, value, _ := strings.Cut(argv[0], "=")
		switch key {
		case "CGO_ENABLED":
			cgo = true
		case "GOOS", "GOARCH":
			if value == "" {
				return nil
			}
		default:
			return nil
		}
		env[key] = value
		argv = argv[1:]
	}
	if !cgo || env["CGO_ENABLED"] != "0" || (env["GOOS"] != "" && env["GOOS"] != "linux") || (env["GOARCH"] != "" && env["GOARCH"] != "amd64") {
		return nil
	}
	cmd, ok := goBuild(argv)
	if !ok || cmd.unsupported || cmd.entry == "" {
		return nil
	}
	return argv[1:]
}

func goInvocation(run *instructions.RunCommand, env scriptValues) []string {
	if !run.PrependShell {
		return run.CmdLine
	}
	commands := buildCommands(run)
	if len(commands) == 0 || len(run.CmdLine) != 1 {
		return nil
	}
	for _, step := range commands[:len(commands)-1] {
		switch step[0] {
		case "export", "unset", "eval", "set", "read", "exec", ".", "source", "alias":
			return nil
		}
	}
	steps := strings.Split(run.CmdLine[0], "&&")
	last := steps[len(steps)-1]
	// Expansion may fill a linker value, but may not inject extra words.
	s := shell.NewLex('\\')
	s.SkipUnsetEnv = true
	raw, err := s.ProcessWords(last, scriptValues{})
	if err != nil {
		return nil
	}
	s.SkipUnsetEnv = false
	parsed, err := s.ProcessWordWithMatches(last, env)
	if err != nil || len(parsed.Unmatched) != 0 || len(parsed.Words) != len(raw) {
		return nil
	}
	return parsed.Words
}
