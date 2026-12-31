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
	// cargoUses[stageIdx][cmdIdx] says what the recipe uses of the stage after a RUN
	// that names Cargo. It is nil for other RUNs and when Cargo has to compile.
	cargoUses [][]*shim.CargoUses
	// skipCmd[stageIdx][cmdIdx] marks a command as safely skippable in SBOM mode.
	skipCmd [][]bool
	// trailingCopy[stageIdx][cmdIdx] marks a COPY with no subsequent non-skipped RUN.
	trailingCopy [][]bool
}

func analyzeSlice(r *recipe.Recipe, plan *recipe.StagePlan, strict, noShims bool) *sliceAnalysis {
	n := len(r.Stages)
	a := &sliceAnalysis{
		stageHasDownstreamRun: make([]bool, n),
		cargoUses:             make([][]*shim.CargoUses, n),
		skipCmd:               make([][]bool, n),
		trailingCopy:          make([][]bool, n),
	}
	reachable := make(map[int]bool, len(plan.Order))
	for _, idx := range plan.Order {
		reachable[idx] = true
		m := len(r.Stages[idx].Commands)
		a.cargoUses[idx] = make([]*shim.CargoUses, m)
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
					if script := runText(run); strings.Contains(script, "cargo") {
						a.cargoUses[idx][j] = stageUses(r, plan, idx, j, afterCargo(script))
					}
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

var cargoBuild = regexp.MustCompile(`\bcargo\s+(\+\S+\s+)?(build|install)\b[^;&|\n]*`)

// afterCargo returns the part of a script after its first Cargo build, or all of it if
// something else starts Cargo.
func afterCargo(script string) string {
	if found := cargoBuild.FindStringIndex(script); found != nil {
		script = script[found[1]:]
	}
	return strings.TrimSpace(script)
}

// stageUses lists what the recipe takes from a stage after one of its commands, directly
// or through a stage built FROM it. rest is what follows Cargo in the command itself.
// It returns nil if a source path is not literal.
func stageUses(r *recipe.Recipe, plan *recipe.StagePlan, idx, cmdIdx int, rest string) *shim.CargoUses {
	inherits := func(stage int) bool {
		ok := true
		for ok && stage != idx {
			stage, ok = r.BaseStage(stage)
		}
		return ok
	}
	uses := &shim.CargoUses{Shipped: inherits(plan.Order[len(plan.Order)-1])}
	literal := true
	take := func(source string) {
		literal = literal && !strings.ContainsAny(source, "$*?[\\")
		uses.Copies = append(uses.Copies, path.Clean("/"+source))
	}
	later := []string{rest}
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
				reads := inherited && (consumer != idx || i > cmdIdx)
				for _, m := range instructions.GetMounts(c) {
					if from, ok := r.StageIndex(m.From); m.From == "" || !ok || !inherits(from) {
						continue
					}
					if path.Clean("/"+m.Source) == "/" {
						reads = true
					} else {
						take(m.Source)
					}
				}
				if reads {
					later = append(later, runText(c))
				}
			}
		}
	}
	if !literal {
		return nil
	}
	for _, script := range later {
		uses.Later = uses.Later || script != ""
		uses.Named = append(uses.Named, cargoPaths(script)...)
	}
	for _, list := range []*[]string{&uses.Copies, &uses.Named} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return uses
}

// cargoPaths returns the words of a script that can name something in a target directory,
// except where the script removes it or runs Cargo again.
func cargoPaths(script string) (named []string) {
	for _, command := range strings.FieldsFunc(script, func(r rune) bool { return strings.ContainsRune(";&|\n", r) }) {
		words := strings.FieldsFunc(command, func(r rune) bool { return strings.ContainsRune(" \t\r\\\"'`=()<>", r) })
		if len(words) > 0 && (words[0] == "rm" || words[0] == "cargo") {
			continue
		}
		for _, word := range words {
			if !strings.HasPrefix(word, "-") && (strings.Contains(word, "target") || strings.Contains(word, "release") || strings.Contains(word, "debug")) {
				named = append(named, word)
			}
		}
	}
	return named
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
