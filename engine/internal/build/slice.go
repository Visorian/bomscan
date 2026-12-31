package build

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

// sliceAnalysis captures static backward-slicing facts over the reachable
// Dockerfile stage DAG so SBOM-mode builds can elide runtime-only work
// (trailing chown RUNs, trailing COPY --chown) and tell the Cargo shim which
// outputs the recipe uses.
type sliceAnalysis struct {
	// stageHasDownstreamRun is true if any reachable consumer stage (via FROM,
	// COPY --from, or RUN --mount=from) executes a non-skipped RUN after
	// consuming this stage.
	stageHasDownstreamRun []bool
	// cargoUses[stageIdx][cmdIdx] is what the recipe takes from the stage after a RUN.
	cargoUses [][][]string
	// skipCmd[stageIdx][cmdIdx] marks a command as safely skippable in SBOM mode.
	skipCmd [][]bool
	// trailingCopy[stageIdx][cmdIdx] marks a COPY with no subsequent non-skipped RUN.
	trailingCopy [][]bool
}

func analyzeSlice(r *recipe.Recipe, plan *recipe.StagePlan, strict, noShims bool) *sliceAnalysis {
	n := len(r.Stages)
	a := &sliceAnalysis{
		stageHasDownstreamRun: make([]bool, n),
		cargoUses:             make([][][]string, n),
		skipCmd:               make([][]bool, n),
		trailingCopy:          make([][]bool, n),
	}
	reachable := make(map[int]bool, len(plan.Order))
	for _, idx := range plan.Order {
		reachable[idx] = true
		m := len(r.Stages[idx].Commands)
		a.cargoUses[idx] = make([][]string, m)
		a.skipCmd[idx] = make([]bool, m)
		a.trailingCopy[idx] = make([]bool, m)
	}

	// Walk reachable stages in reverse topological order (plan.Order guarantees
	// every producer stage appears before every consumer stage) so downstream
	// RUN reachability propagates transitively through FROM, COPY --from, and
	// RUN --mount=from in a single exact bottom-up pass.
	for i := len(plan.Order) - 1; i >= 0; i-- {
		idx := plan.Order[i]
		cmds := r.Stages[idx].Commands
		seenRunAfter := a.stageHasDownstreamRun[idx]
		for j := len(cmds) - 1; j >= 0; j-- {
			switch c := cmds[j].(type) {
			case *instructions.RunCommand:
				if !strict && !seenRunAfter && isOwnershipOnlyRun(c) {
					a.skipCmd[idx][j] = true
					continue
				}
				seenRunAfter = true
				for _, m := range instructions.GetMounts(c) {
					if m.From != "" {
						if srcIdx, ok := r.StageIndex(m.From); ok && reachable[srcIdx] {
							a.stageHasDownstreamRun[srcIdx] = true
						}
					}
				}
			case *instructions.CopyCommand:
				if !strict && !seenRunAfter {
					a.trailingCopy[idx][j] = true
				}
				if c.From != "" {
					if fromIdx, ok := r.StageIndex(c.From); ok && reachable[fromIdx] && seenRunAfter {
						a.stageHasDownstreamRun[fromIdx] = true
					}
				}
			}
		}
		if parent, ok := r.BaseStage(idx); ok && reachable[parent] && seenRunAfter {
			a.stageHasDownstreamRun[parent] = true
		}
	}

	if !strict && !noShims && shim.CurrentArchSupported() {
		for _, idx := range plan.Order {
			for j, command := range r.Stages[idx].Commands {
				if run, ok := command.(*instructions.RunCommand); ok {
					a.cargoUses[idx][j] = stageUses(r, plan, idx, j, runText(run))
				}
			}
		}
	}
	return a
}

// runText returns what a RUN passes to its shell, including heredocs.
func runText(c *instructions.RunCommand) string {
	text := strings.Join(c.CmdLine, " ")
	for _, file := range c.Files {
		text += "\n" + file.Data
	}
	return text
}

var cargoBuild = regexp.MustCompile(`\bcargo\s+(\+\S+\s+)?(build|install|chef\s+cook)\b[^;&|\n]*`)

// stageUses lists what the recipe takes from a stage after one of its commands, directly
// or through a stage built FROM it. script is the text of that command. The paths are
// absolute, or relative to where the command runs, and can have the wildcards of
// path.Match. It leaves out a path that depends on a variable or is the whole stage.
func stageUses(r *recipe.Recipe, plan *recipe.StagePlan, idx, cmdIdx int, script string) (sources []string) {
	inherits := func(stage int) bool {
		ok := true
		for ok && stage != idx {
			stage, ok = r.BaseStage(stage)
		}
		return ok
	}
	take := func(source string) {
		source = path.Clean("/" + variable.ReplaceAllString(source, "*"))
		if source != "/" && !strings.HasPrefix(source, "/*") && !strings.Contains(source, "\\") {
			sources = append(sources, source)
		}
	}
	if found := cargoBuild.FindStringIndex(script); found != nil {
		sources = copiedPaths(script[found[1]:])
	}
	for _, consumer := range plan.Order {
		inherited := inherits(consumer)
		for i, command := range r.Stages[consumer].Commands {
			switch c := command.(type) {
			case *instructions.CopyCommand:
				if from, ok := r.StageIndex(c.From); c.From != "" && ok && inherits(from) {
					for _, source := range c.SourcePaths {
						take(source)
					}
				}
			case *instructions.RunCommand:
				for _, m := range instructions.GetMounts(c) {
					if from, ok := r.StageIndex(m.From); m.From != "" && ok && inherits(from) {
						take(m.Source)
					}
				}
				if inherited && (consumer != idx || i > cmdIdx) {
					sources = append(sources, copiedPaths(runText(c))...)
				}
			}
		}
	}
	slices.Sort(sources)
	return slices.Compact(sources)
}

var (
	variable     = regexp.MustCompile(`\$\{[^{}]*\}|\$\w+`)
	substitution = regexp.MustCompile("\\$\\([^()]*\\)|`[^`]*`")
	redirection  = regexp.MustCompile(`\d*[<>]+&?\s*[^\s;&|()]*`)
)

// copiedPaths returns the sources of the cp, install and mv commands in a script.
func copiedPaths(script string) (sources []string) {
	script = substitution.ReplaceAllString(strings.ReplaceAll(script, "\\\n", " "), "$")
	script = redirection.ReplaceAllString(script, "")
	dir := ""
	for _, command := range strings.FieldsFunc(script, func(r rune) bool { return strings.ContainsRune(";&|()\n", r) }) {
		var files []string
		words := strings.FieldsFunc(command, func(r rune) bool { return strings.ContainsRune(" \t\r\"'", r) })
		for i := 1; i < len(words); i++ {
			if slices.Contains([]string{"-g", "-m", "-o"}, words[i]) {
				i++
			} else if name := words[i]; !strings.HasPrefix(name, "-") {
				if dir != "" && !path.IsAbs(name) {
					name = dir + "/" + name
				}
				files = append(files, name)
			}
		}
		if len(files) == 0 {
			continue
		}
		switch words[0] {
		case "cd":
			dir = files[0]
		case "cp", "install", "mv":
			for _, file := range files[:len(files)-1] {
				if !strings.ContainsAny(file, "$\\") {
					sources = append(sources, path.Clean(file))
				}
			}
		}
	}
	return sources
}

// isOwnershipOnlyRun reports whether a shell RUN command consists exclusively
// of chown/chgrp operations with no mounts, pipes, redirections, or subshells.
// Neither user creation (adduser/useradd) nor chmod (which sets exec bits) is
// skipped.
func isOwnershipOnlyRun(c *instructions.RunCommand) bool {
	if !c.PrependShell || len(c.CmdLine) == 0 || len(instructions.GetMounts(c)) > 0 {
		return false
	}
	script := strings.TrimSpace(strings.Join(c.CmdLine, " "))
	if script == "" {
		return false
	}
	if strings.ContainsAny(script, "|><`$\n") || strings.Contains(script, "||") {
		return false
	}
	parts := splitShellAndOrSemi(script)
	if len(parts) == 0 {
		return false
	}
	for _, seg := range parts {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		switch path.Base(fields[0]) {
		case "chown", "chgrp":
		default:
			return false
		}
	}
	return true
}

func splitShellAndOrSemi(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ';' {
			out = append(out, s[start:i])
			start = i + 1
		} else if s[i] == '&' && i+1 < len(s) && s[i+1] == '&' {
			out = append(out, s[start:i])
			i++
			start = i + 1
		} else if s[i] == '&' {
			// Background operator '&' is not simple sequential chaining.
			return nil
		}
	}
	out = append(out, s[start:])
	return out
}
