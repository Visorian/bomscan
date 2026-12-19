package recipe

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"unicode"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
	"github.com/moby/patternmatcher"
	"github.com/moby/patternmatcher/ignorefile"
)

type Recipe struct {
	Stages      []instructions.Stage
	MetaArgs    []instructions.ArgCommand
	EscapeToken rune
}

// OpenContextFile confines Dockerfiles and ignore files to the build context.
func OpenContextFile(root *os.Root, name string) (*os.File, error) {
	file, err := root.Open(name)
	// os.Root's escape error is unexported. Only the diagnostic depends on its text.
	if pe, ok := errors.AsType[*os.PathError](err); ok && pe.Err.Error() == "path escapes from parent" {
		return nil, fmt.Errorf("%s points outside the build context", name)
	}
	return file, err
}

func ReadDockerfile(root *os.Root, name string) ([]byte, error) {
	file, err := OpenContextFile(root, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

func Parse(input io.Reader) (*Recipe, error) {
	parsed, err := parser.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("parse Dockerfile: %w", err)
	}
	for _, node := range parsed.AST.Children {
		if err := validateNode(node); err != nil {
			return nil, err
		}
	}
	stages, args, err := instructions.Parse(parsed.AST, nil)
	if err != nil {
		return nil, fmt.Errorf("parse Dockerfile instructions: %w", err)
	}
	if len(stages) == 0 {
		return nil, fmt.Errorf("Dockerfile has no build stages")
	}
	names := make(map[string]bool)
	for i := range stages {
		stage := &stages[i]
		if stage.Name != "" {
			name := strings.ToLower(stage.Name)
			if names[name] {
				return nil, at(stage.Location, "duplicate stage name %q", stage.Name)
			}
			names[name] = true
		}
		for _, command := range stage.Commands {
			if err := validateCommand(command, parsed.EscapeToken); err != nil {
				return nil, err
			}
		}
	}
	result := &Recipe{Stages: stages, MetaArgs: args, EscapeToken: parsed.EscapeToken}
	// Validate dependencies in every stage before any caller begins execution.
	for i := range stages {
		if _, err := result.dependencies(i); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func validateNode(node *parser.Node) error {
	name := strings.ToLower(node.Value)
	var allowed map[string]bool
	switch name {
	case "from":
		allowed = map[string]bool{"platform": true}
	case "copy":
		allowed = map[string]bool{"from": true, "chown": true, "link": true, "chmod": true}
	case "run":
		allowed = map[string]bool{"mount": true}
	case "healthcheck":
		allowed = map[string]bool{"interval": true, "timeout": true, "start-period": true, "start-interval": true, "retries": true}
	case "arg", "env", "workdir", "user", "expose", "cmd", "entrypoint", "label", "maintainer", "shell", "stopsignal", "volume":
	default:
		return at(node.Location(), "unsupported instruction %s", strings.ToUpper(name))
	}
	for _, raw := range node.Flags {
		flag, _, _ := strings.Cut(strings.TrimPrefix(raw, "--"), "=")
		if !allowed[flag] {
			return at(node.Location(), "unsupported %s flag --%s", strings.ToUpper(name), flag)
		}
	}
	if len(node.Heredocs) != 0 {
		return at(node.Location(), "heredocs are not supported")
	}
	return nil
}

func validateCommand(command instructions.Command, escapeToken rune) error {
	switch command := command.(type) {
	case *instructions.RunCommand:
		if err := command.Expand(func(value string) (string, error) { return value, nil }); err != nil {
			return at(command.Location(), "parse RUN mounts: %v", err)
		}
		return ValidateMounts(command)
	case *instructions.CopyCommand:
		if command.Chown != "" && !strings.Contains(command.Chown, "$") {
			if err := ValidateCopyOwner(command.Chown, command.Link); err != nil {
				return at(command.Location(), "COPY --chown: %v", err)
			}
		}
		if command.Chmod != "" && !strings.Contains(command.Chmod, "$") {
			word, _, err := shell.NewLex(escapeToken).ProcessWord(command.Chmod, nil)
			if err != nil {
				return at(command.Location(), "COPY --chmod: %v", err)
			}
			if _, err := CopyMode(word); err != nil {
				return at(command.Location(), "%v", err)
			}
		}
	case *instructions.UserCommand:
		if !strings.Contains(command.User, "$") {
			if err := ValidateUser(command.User); err != nil {
				return at(command.Location(), "USER: %v", err)
			}
		}
	case *instructions.StopSignalCommand:
		if !strings.Contains(command.Signal, "$") {
			word, _, err := shell.NewLex(escapeToken).ProcessWord(command.Signal, nil)
			if err != nil {
				return at(command.Location(), "STOPSIGNAL: %v", err)
			}
			if err := ValidateStopSignal(word); err != nil {
				return at(command.Location(), "STOPSIGNAL: %v", err)
			}
		}
	case *instructions.CmdCommand:
		if command.PrependShell {
			return at(command.Location(), "CMD requires JSON form")
		}
	case *instructions.EntrypointCommand:
		if command.PrependShell {
			return at(command.Location(), "ENTRYPOINT requires JSON form")
		}
	}
	return nil
}

// ValidateMounts is also called after build-argument expansion.
func ValidateMounts(command *instructions.RunCommand) error {
	for _, mount := range instructions.GetMounts(command) {
		if mount.Env != nil {
			return at(command.Location(), "RUN mount env is not supported")
		}
		if mount.Target == "" || !path.IsAbs(mount.Target) || path.Clean(mount.Target) == "/" {
			return at(command.Location(), "RUN mount target must be an absolute path below /")
		}
		switch mount.Type {
		case instructions.MountTypeCache:
			if mount.From != "" || mount.Source != "" || mount.ReadOnly {
				return at(command.Location(), "cache mounts require a writable, unseeded cache")
			}
			if mount.CacheSharing != "" && mount.CacheSharing != instructions.MountSharingLocked && mount.CacheSharing != instructions.MountSharingShared {
				return at(command.Location(), "unsupported cache sharing %q", mount.CacheSharing)
			}
			if mount.Mode != nil || mount.UID != nil || mount.GID != nil {
				return at(command.Location(), "cache mount mode, uid and gid are not supported")
			}
		case instructions.MountTypeBind:
			if mount.From == "" || !mount.ReadOnly {
				return at(command.Location(), "bind mounts require a stage source and read-only access")
			}
			if mount.CacheID != "" {
				return at(command.Location(), "bind mount cache ids are not supported")
			}
		default:
			return at(command.Location(), "unsupported RUN mount type %q", mount.Type)
		}
	}
	return nil
}

// ValidateCopyOwner rejects named owners when --link has no filesystem to resolve them against.
func ValidateCopyOwner(value string, link bool) error {
	if err := ValidateUser(value); err != nil {
		return err
	}
	if link && strings.Trim(value, "0123456789:") != "" {
		return fmt.Errorf("--link requires numeric user and group IDs, got %q", value)
	}
	return nil
}

// CopyMode converts Dockerfile octal modes to Go's separate permission and special bits.
func CopyMode(value string) (*os.FileMode, error) {
	if value == "" {
		return nil, nil
	}
	bits, err := strconv.ParseUint(value, 8, 12)
	if err != nil {
		return nil, fmt.Errorf("COPY --chmod requires an octal mode from 0 to 07777, got %q", value)
	}
	mode := os.FileMode(bits).Perm()
	if bits&04000 != 0 {
		mode |= os.ModeSetuid
	}
	if bits&02000 != 0 {
		mode |= os.ModeSetgid
	}
	if bits&01000 != 0 {
		mode |= os.ModeSticky
	}
	return &mode, nil
}

func ValidateUser(value string) error {
	parts := strings.Split(value, ":")
	if len(parts) > 2 || value == "" {
		return fmt.Errorf("expected a user or user:group, got %q", value)
	}
	for _, part := range parts {
		if part == "" || strings.ContainsAny(part, "/\\\x00") || strings.HasPrefix(part, "-") || strings.IndexFunc(part, unicode.IsSpace) >= 0 {
			return fmt.Errorf("expected a user or user:group, got %q", value)
		}
		if strings.Trim(part, "0123456789") == "" {
			if _, err := strconv.ParseUint(part, 10, 32); err != nil {
				return fmt.Errorf("invalid uid or gid in %q: %w", value, err)
			}
		}
	}
	return nil
}

var linuxSignalNames = map[string]bool{
	"ABRT": true, "ALRM": true, "BUS": true, "CHLD": true, "CLD": true,
	"CONT": true, "FPE": true, "HUP": true, "ILL": true, "INT": true,
	"IO": true, "IOT": true, "KILL": true, "PIPE": true, "POLL": true,
	"PROF": true, "PWR": true, "QUIT": true, "SEGV": true, "STKFLT": true,
	"STOP": true, "SYS": true, "TERM": true, "TRAP": true, "TSTP": true,
	"TTIN": true, "TTOU": true, "URG": true, "USR1": true, "USR2": true,
	"VTALRM": true, "WINCH": true, "XCPU": true, "XFSZ": true,
	"RTMIN": true, "RTMIN+1": true, "RTMIN+2": true, "RTMIN+3": true,
	"RTMIN+4": true, "RTMIN+5": true, "RTMIN+6": true, "RTMIN+7": true,
	"RTMIN+8": true, "RTMIN+9": true, "RTMIN+10": true, "RTMIN+11": true,
	"RTMIN+12": true, "RTMIN+13": true, "RTMIN+14": true, "RTMIN+15": true,
	"RTMAX-14": true, "RTMAX-13": true, "RTMAX-12": true, "RTMAX-11": true,
	"RTMAX-10": true, "RTMAX-9": true, "RTMAX-8": true, "RTMAX-7": true,
	"RTMAX-6": true, "RTMAX-5": true, "RTMAX-4": true, "RTMAX-3": true,
	"RTMAX-2": true, "RTMAX-1": true, "RTMAX": true,
}

// ValidateStopSignal checks a Linux STOPSIGNAL value after Dockerfile word
// expansion. It accepts Linux signal names (with optional SIG prefix, matching
// moby/sys/signal's Linux SignalMap without zero-padded real-time offsets) and
// unsigned Linux signal numbers in 1..64.
func ValidateStopSignal(value string) error {
	if value == "" {
		return fmt.Errorf("invalid signal %q", value)
	}
	if strings.Trim(value, "0123456789") == "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 64 {
			return fmt.Errorf("invalid signal %q", value)
		}
		return nil
	}
	name := strings.TrimPrefix(strings.ToUpper(value), "SIG")
	if linuxSignalNames[name] {
		return nil
	}
	return fmt.Errorf("invalid signal %q", value)
}

func (recipe *Recipe) StageIndex(reference string) (int, bool) {
	if index, err := strconv.Atoi(reference); err == nil {
		return index, index >= 0 && index < len(recipe.Stages)
	}
	for index, stage := range recipe.Stages {
		if stage.Name != "" && strings.EqualFold(stage.Name, reference) {
			return index, true
		}
	}
	return 0, false
}

// BaseStage resolves a stage's FROM name. Like BuildKit, only an earlier stage can
// provide it, so `FROM alpine AS alpine` names the image.
func (recipe *Recipe) BaseStage(index int) (int, bool) {
	for parent := index - 1; parent >= 0; parent-- {
		name := recipe.Stages[parent].Name
		if name != "" && strings.EqualFold(name, recipe.Stages[index].BaseName) {
			return parent, true
		}
	}
	return 0, false
}

// StagePlan holds the reachable stages for a target in deterministic
// topological order along with each stage's direct stage dependencies.
type StagePlan struct {
	Order        []int
	Dependencies map[int][]int
}

func (recipe *Recipe) PlanGraph(target string) (*StagePlan, error) {
	selected := len(recipe.Stages) - 1
	if target != "" {
		var found bool
		selected, found = recipe.StageIndex(target)
		if !found {
			return nil, fmt.Errorf("unknown target %q", target)
		}
	}
	state := make([]uint8, len(recipe.Stages))
	var order []int
	depsByStage := make(map[int][]int)
	var visit func(int) error
	visit = func(index int) error {
		if state[index] == 2 {
			return nil
		}
		if state[index] == 1 {
			return at(recipe.Stages[index].Location, "stage dependency cycle")
		}
		state[index] = 1
		dependencies, err := recipe.dependencies(index)
		if err != nil {
			return err
		}
		depsByStage[index] = dependencies
		for _, dependency := range dependencies {
			if err := visit(dependency); err != nil {
				return err
			}
		}
		state[index] = 2
		order = append(order, index)
		return nil
	}
	if err := visit(selected); err != nil {
		return nil, err
	}
	return &StagePlan{Order: order, Dependencies: depsByStage}, nil
}

func (recipe *Recipe) dependencies(index int) ([]int, error) {
	stage := recipe.Stages[index]
	var dependencies []int
	add := func(reference string, location []parser.Range) error {
		dependency, found := recipe.StageIndex(reference)
		if !found {
			return at(location, "unknown source stage %q; external COPY and bind sources are not supported", reference)
		}
		if dependency >= index {
			return at(location, "source stage %q must precede its consumer", reference)
		}
		for _, existing := range dependencies {
			if existing == dependency {
				return nil
			}
		}
		dependencies = append(dependencies, dependency)
		return nil
	}
	if parent, found := recipe.BaseStage(index); found {
		dependencies = append(dependencies, parent)
	}
	for _, command := range stage.Commands {
		switch command := command.(type) {
		case *instructions.CopyCommand:
			if command.From != "" {
				if err := add(command.From, command.Location()); err != nil {
					return nil, err
				}
			}
		case *instructions.RunCommand:
			for _, mount := range instructions.GetMounts(command) {
				if mount.From != "" {
					if err := add(mount.From, command.Location()); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return dependencies, nil
}

func ReadIgnore(input io.Reader) (*patternmatcher.PatternMatcher, error) {
	patterns, err := ignorefile.ReadAll(input)
	if err != nil {
		return nil, fmt.Errorf("read dockerignore: %w", err)
	}
	matcher, err := patternmatcher.New(patterns)
	if err != nil {
		return nil, fmt.Errorf("parse dockerignore: %w", err)
	}
	return matcher, nil
}

func at(location []parser.Range, format string, args ...any) error {
	message := fmt.Sprintf(format, args...)
	if len(location) == 0 {
		return fmt.Errorf("Dockerfile: %s", message)
	}
	return fmt.Errorf("Dockerfile:%d: %s", location[0].Start.Line, message)
}
