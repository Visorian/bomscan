package recipe

import (
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// ScriptCopy describes a local overlay relative to the project root. A
// destination without a trailing slash can still be an existing directory.
type ScriptCopy struct {
	Source string `json:"source"`
	Path   string `json:"path"`
}

type scriptValues map[string]string

func (v scriptValues) Get(key string) (string, bool) {
	value, ok := v[key]
	return value, ok
}

func (v scriptValues) Keys() []string { return slices.Collect(maps.Keys(v)) }

var envName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*$`)

func (v scriptValues) set(lex *shell.Lex, key, raw string, before scriptValues) {
	value, missing, err := lex.ProcessWord(raw, before)
	if !envName.MatchString(key) || err != nil || len(missing) != 0 ||
		strings.ContainsAny(value, "\x00\r\n`") || strings.Contains(value, "$(") {
		delete(v, key)
		return
	}
	v[key] = value
}

// Only explicitly redeclared globals are visible inside a stage. ENV takes
// precedence over ARG and all assignments in one ENV read the previous state.
func scriptEnv(lex *shell.Lex, args []instructions.ArgCommand, commands []instructions.Command, globals scriptValues) scriptValues {
	return scriptEnvWithVersion(lex, args, commands, globals, "")
}

func scriptEnvWithVersion(lex *shell.Lex, args []instructions.ArgCommand, commands []instructions.Command, globals scriptValues, version string) scriptValues {
	for _, cmd := range args {
		for _, arg := range cmd.Args {
			if arg.Key == "VERSION" && version != "" {
				globals[arg.Key] = version
			} else if arg.Value != nil {
				globals.set(lex, arg.Key, *arg.Value, globals)
			}
		}
	}
	values := scriptValues{}
	fixed := map[string]bool{}
	for _, cmd := range commands {
		switch c := cmd.(type) {
		case *instructions.ArgCommand:
			for _, arg := range c.Args {
				if fixed[arg.Key] {
					continue
				}
				if arg.Key == "VERSION" && version != "" {
					values[arg.Key] = version
				} else if arg.Value != nil {
					values.set(lex, arg.Key, *arg.Value, values)
				} else if global, ok := globals[arg.Key]; ok {
					if _, set := values[arg.Key]; !set {
						values[arg.Key] = global
					}
				}
			}
		case *instructions.EnvCommand:
			before := values
			if len(c.Env) > 1 {
				before = maps.Clone(values)
			}
			for _, pair := range c.Env {
				fixed[pair.Key] = true
				values.set(lex, pair.Key, pair.Value, before)
			}
		}
	}
	return values
}

func scriptCopies(commands []instructions.Command) (string, []ScriptCopy) {
	var dir string
	var copied bool
	var copies []ScriptCopy
	for _, cmd := range commands {
		switch c := cmd.(type) {
		case *instructions.WorkdirCommand:
			dir = ""
			if root := strings.TrimSuffix(c.Path, "/"); c.Path == "/" || runtimePath(root) {
				dir = root + "/"
			}
			copied, copies = false, nil
		case *instructions.CopyCommand:
			if dir == "" || c.From != "" || !singleCopy(c) {
				continue
			}
			if (c.SourcePaths[0] == "." || c.SourcePaths[0] == "./") && (c.DestPath == "." || c.DestPath == "./") {
				copied, copies = true, nil
				continue
			}
			if !copied {
				continue
			}
			src := strings.TrimPrefix(c.SourcePaths[0], "./")
			dest := strings.TrimPrefix(strings.TrimPrefix(c.DestPath, dir), "./")
			file := strings.TrimSuffix(dest, "/")
			if src != "." && sourcePath.MatchString(src) && fs.ValidPath(src) &&
				file != "." && sourcePath.MatchString(file) && fs.ValidPath(file) {
				copies = append(copies, ScriptCopy{Source: src, Path: dest})
			}
		}
	}
	if !copied {
		return "", nil
	}
	return dir, copies
}

// Only literal COPY sources in the script's project can identify deployment
// trees. Ownership and permissions at the destination don't change the source.
func scriptOutputs(stages []instructions.Stage, builder int, dir string) []string {
	last := len(stages) - 1
	if dir == "" || builder == last {
		return nil
	}
	recipe := Recipe{Stages: stages}
	var outputs []string
	for _, cmd := range stages[last].Commands {
		c, ok := cmd.(*instructions.CopyCommand)
		if !ok || c.From == "" || len(c.ExcludePatterns) != 0 || c.Parents {
			continue
		}
		if index, found := recipe.StageIndex(c.From); !found || index != builder {
			continue
		}
		for _, raw := range c.SourcePaths {
			src := "/" + strings.TrimPrefix(strings.TrimPrefix(raw, "/"), "./")
			file, inside := strings.CutPrefix(strings.TrimSuffix(src, "/"), dir)
			if inside && file != "." && fs.ValidPath(file) && sourcePath.MatchString(file) &&
				!slices.Contains(strings.Split(file, "/"), "node_modules") {
				outputs = append(outputs, file)
			}
		}
	}
	return outputs
}
