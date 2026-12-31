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
	// that names Cargo. It is nil for other RUNs, so that their cache keys do not depend
	// on the rest of the recipe.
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
						a.cargoUses[idx][j] = stageUses(r, plan, idx, j, script)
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

var cargoBuild = regexp.MustCompile(`\bcargo\s+(\+\S+\s+)?(build|install|chef\s+cook)\b[^;&|\n]*`)

// stageUses lists what the recipe takes from a stage after one of its commands, directly
// or through a stage built FROM it. script is the text of that command.
func stageUses(r *recipe.Recipe, plan *recipe.StagePlan, idx, cmdIdx int, script string) *shim.CargoUses {
	inherits := func(stage int) bool {
		ok := true
		for ok && stage != idx {
			stage, ok = r.BaseStage(stage)
		}
		return ok
	}
	uses := &shim.CargoUses{Shipped: inherits(plan.Order[len(plan.Order)-1])}
	take := func(sources []string, known bool) {
		uses.Copies = append(uses.Copies, sources...)
		uses.Shipped = uses.Shipped || !known
	}
	takeSource := func(source string) {
		source = path.Clean("/" + variable.ReplaceAllString(source, "*"))
		if source == "/" || strings.HasPrefix(source, "/*") || strings.Contains(source, "\\") {
			take(nil, false)
		} else {
			take([]string{source}, true)
		}
	}
	if found := cargoBuild.FindStringIndex(script); found != nil {
		script = script[found[1]:]
	}
	take(takenPaths(script))
	for _, consumer := range plan.Order {
		inherited := inherits(consumer)
		for i, command := range r.Stages[consumer].Commands {
			switch c := command.(type) {
			case *instructions.CopyCommand:
				if from, ok := r.StageIndex(c.From); c.From != "" && ok && inherits(from) {
					for _, source := range c.SourcePaths {
						takeSource(source)
					}
				}
			case *instructions.RunCommand:
				for _, m := range instructions.GetMounts(c) {
					if from, ok := r.StageIndex(m.From); m.From != "" && ok && inherits(from) {
						takeSource(m.Source)
					}
				}
				if inherited && (consumer != idx || i > cmdIdx) {
					take(takenPaths(runText(c)))
				}
			}
		}
	}
	slices.Sort(uses.Copies)
	uses.Copies = slices.Compact(uses.Copies)
	return uses
}

var (
	variable     = regexp.MustCompile(`\$\{[^{}]*\}|\$\w+`)
	substitution = regexp.MustCompile("\\$\\(([^()]*)\\)|`([^`]*)`")
)

// takenPaths returns the paths that the commands of a script can take files from. They
// are not known if it has a command that this function does not know.
func takenPaths(script string) (paths []string, known bool) {
	known = true
	for {
		inner := substitution.FindStringSubmatchIndex(script)
		if inner == nil {
			break
		}
		// The commands inside run too. Their output is any name.
		script = script[:inner[0]] + "*" + script[inner[1]:] + "\n" + strings.Trim(script[inner[0]:inner[1]], "$()`")
	}
	script = variable.ReplaceAllString(strings.ReplaceAll(script, "\\\n", " "), "*")
	dir := ""
	for _, command := range strings.FieldsFunc(script, func(r rune) bool { return strings.ContainsRune(";&|\n", r) }) {
		words := strings.FieldsFunc(command, func(r rune) bool { return strings.ContainsRune(" \t\r\"'()<>", r) })
		for len(words) > 0 && strings.Contains(words[0], "=") {
			words = words[1:]
		}
		if len(words) == 0 || len(words) == 1 && strings.HasPrefix(command, "<<") {
			continue // The lines of a here-document follow.
		}
		name, args := words[0], words[1:]
		var files []string
		for i := 0; i < len(args); i++ {
			if slices.Contains([]string{"-g", "-m", "-o"}, args[i]) {
				i++
			} else if !strings.HasPrefix(args[i], "-") && args[i] != "\\" {
				files = append(files, args[i])
			}
		}
		switch name {
		case "apk", "apt", "apt-get", "cargo", "chmod", "chown", "mkdir", "rm", "set", "strip", "true", "uname", "xx-cargo", "xx-verify":
			continue
		case "echo", "ls":
			// Another command can get the names from them.
			for _, file := range files {
				if strings.Contains(joinPath(dir, file)+"/", "/build/") {
					paths = append(paths, joinPath(dir, file))
				}
			}
			continue
		case "cd":
			if len(files) == 1 {
				dir = joinPath(dir, files[0])
				continue
			}
			dir = "*"
		case "cp", "install", "ln", "mv":
			// The last one is the destination, unless an option names it.
			if len(files) > 1 && !slices.ContainsFunc(args, func(arg string) bool {
				return strings.HasPrefix(arg, "-t") || strings.HasPrefix(arg, "--t")
			}) {
				for _, file := range files[:len(files)-1] {
					file = joinPath(dir, file)
					known = known && !strings.HasPrefix(file, "*") && !strings.HasPrefix(file, "/*") && !strings.HasPrefix(file, "..") && !strings.Contains(file, "\\")
					paths = append(paths, file)
				}
				continue
			}
		}
		known = false
		// Such a command can do without files that it does not find.
		for _, file := range files {
			if file = joinPath(dir, file); name == "find" || file != "." && !strings.HasPrefix(file, "*") {
				paths = append(paths, file)
			}
		}
	}
	return paths, known
}

func joinPath(dir, name string) string {
	if !path.IsAbs(name) {
		name = dir + "/" + name
		if dir == "" {
			name = name[1:]
		}
	}
	if strings.Contains(name, "*") && strings.Contains(name, "..") {
		return "*" // A variable can stand for several directories.
	}
	return path.Clean(name)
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
