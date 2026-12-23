package build

import (
	"path"
	"slices"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

// sliceAnalysis captures static backward-slicing facts over the reachable
// Dockerfile stage DAG so SBOM-mode builds can elide runtime-only work
// (trailing chmod/chown RUNs, trailing COPY --chown) and safely enable
// compiler stubs only when no subsequent RUN can execute the output.
type sliceAnalysis struct {
	// stageHasDownstreamRun is true if any reachable consumer stage (via FROM,
	// COPY --from, or RUN --mount=from) executes a non-skipped RUN after
	// consuming this stage.
	stageHasDownstreamRun []bool
	// cmdAllowGoStub[stageIdx][cmdIdx] is true when Go build stubbing is safe
	// for that specific RUN command.
	cmdAllowGoStub [][]bool
	// cargoUses[stageIdx][cmdIdx] says what the recipe takes from the stage when
	// that RUN may stub its Cargo command, and is nil when Cargo has to compile.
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
		cmdAllowGoStub:        make([][]bool, n),
		cargoUses:             make([][]*shim.CargoUses, n),
		skipCmd:               make([][]bool, n),
		trailingCopy:          make([][]bool, n),
	}
	reachable := make(map[int]bool, len(plan.Order))
	for _, idx := range plan.Order {
		reachable[idx] = true
		m := len(r.Stages[idx].Commands)
		a.cmdAllowGoStub[idx] = make([]bool, m)
		a.cargoUses[idx] = make([]*shim.CargoUses, m)
		a.skipCmd[idx] = make([]bool, m)
		a.trailingCopy[idx] = make([]bool, m)
	}

	fromDescendantHasRun := make([]bool, n)
	stageHasDownstreamExecRun := make([]bool, n)

	// Walk reachable stages in reverse topological order (plan.Order guarantees
	// every producer stage appears before every consumer stage) so downstream
	// RUN and non-metadata-RUN reachability propagate transitively through
	// FROM, COPY --from, and RUN --mount=from in a single exact bottom-up pass.
	for i := len(plan.Order) - 1; i >= 0; i-- {
		idx := plan.Order[i]
		cmds := r.Stages[idx].Commands
		seenRunAfter := a.stageHasDownstreamRun[idx]
		seenExecRunAfter := stageHasDownstreamExecRun[idx]
		for j := len(cmds) - 1; j >= 0; j-- {
			switch c := cmds[j].(type) {
			case *instructions.RunCommand:
				if !strict && !seenRunAfter && isOwnershipOnlyRun(c) {
					a.skipCmd[idx][j] = true
					continue
				}
				seenRunAfter = true
				if !runIsPurePackageOrMetadata(c) {
					seenExecRunAfter = true
				}
				for _, m := range instructions.GetMounts(c) {
					if m.From != "" {
						if srcIdx, ok := r.StageIndex(m.From); ok && reachable[srcIdx] {
							a.stageHasDownstreamRun[srcIdx] = true
							stageHasDownstreamExecRun[srcIdx] = true
						}
					}
				}
			case *instructions.CopyCommand:
				if !strict && !seenRunAfter {
					a.trailingCopy[idx][j] = true
				}
				if c.From != "" {
					if fromIdx, ok := r.StageIndex(c.From); ok && reachable[fromIdx] {
						if seenRunAfter {
							a.stageHasDownstreamRun[fromIdx] = true
						}
						if seenExecRunAfter {
							stageHasDownstreamExecRun[fromIdx] = true
						}
					}
				}
			}
		}
		if parent, ok := r.BaseStage(idx); ok && reachable[parent] {
			if seenRunAfter {
				a.stageHasDownstreamRun[parent] = true
				fromDescendantHasRun[parent] = true
			}
			if seenExecRunAfter {
				stageHasDownstreamExecRun[parent] = true
			}
		}
	}

	// Determine per-command Go build stub safety:
	// Stubbing is allowed ONLY on the final non-skipped RUN in a stage when:
	//   1. No subsequent non-skipped RUN exists in the same stage,
	//   2. No FROM-descendant stage has any non-skipped RUN, and
	//   3. No transitive consumer stage (via any chain of FROM, COPY --from, or
	//      RUN --mount=from) executes a non-metadata RUN.
	if !strict && !noShims && shim.CurrentArchSupported() {
		for _, idx := range plan.Order {
			if fromDescendantHasRun[idx] || stageHasDownstreamExecRun[idx] {
				continue
			}
			cmds := r.Stages[idx].Commands
			for j := len(cmds) - 1; j >= 0; j-- {
				if _, ok := cmds[j].(*instructions.RunCommand); !ok {
					continue
				}
				if a.skipCmd[idx][j] {
					continue
				}
				// Only the final non-skipped RUN in this stage may emit stubs;
				// any earlier RUN in the same stage may be executed by this one.
				a.cmdAllowGoStub[idx][j] = true
				// Running a Cargo stub fails, so no later RUN may see it, not even
				// one that looks like it only runs a package manager.
				if !a.stageHasDownstreamRun[idx] && endsWithCargoOutput(cmds[j].(*instructions.RunCommand)) {
					a.cargoUses[idx][j] = stageUses(r, plan, idx)
				}
				break
			}
		}
	}
	return a
}

// stageUses lists what the recipe copies from a stage, directly or through a
// stage built FROM it. It returns nil if a source path is not literal.
func stageUses(r *recipe.Recipe, plan *recipe.StagePlan, idx int) *shim.CargoUses {
	inherits := func(stage int) bool {
		ok := true
		for ok && stage != idx {
			stage, ok = r.BaseStage(stage)
		}
		return ok
	}
	uses := &shim.CargoUses{Shipped: inherits(plan.Order[len(plan.Order)-1])}
	for _, consumer := range plan.Order {
		for _, command := range r.Stages[consumer].Commands {
			c, ok := command.(*instructions.CopyCommand)
			if !ok || c.From == "" {
				continue
			}
			if from, ok := r.StageIndex(c.From); !ok || !inherits(from) {
				continue
			}
			for _, source := range c.SourcePaths {
				if strings.ContainsAny(source, "$*?[\\") {
					return nil
				}
				uses.Copies = append(uses.Copies, path.Clean("/"+source))
			}
		}
	}
	slices.Sort(uses.Copies)
	uses.Copies = slices.Compact(uses.Copies)
	return uses
}

// endsWithCargoOutput reports whether a shell RUN only prepares the system and
// then runs `cargo build` or `cargo install --path` as its last command, so
// nothing in the RUN can use the output.
func endsWithCargoOutput(c *instructions.RunCommand) bool {
	script := strings.TrimSpace(strings.Join(c.CmdLine, " "))
	if !c.PrependShell || len(c.Files) > 0 || strings.ContainsAny(script, "|><`\n") || strings.Contains(script, "$(") {
		return false
	}
	built := false
	for _, segment := range splitShellAndOrSemi(script) {
		words := commandWords(segment)
		if len(words) == 0 {
			continue
		}
		if built {
			return false
		}
		switch words[0] {
		case "cargo":
			local := func(word string) bool { return word == "--path" || strings.HasPrefix(word, "--path=") }
			if len(words) < 2 || words[1] != "build" && (words[1] != "install" || !slices.ContainsFunc(words, local)) {
				return false
			}
			built = true
		case "cd", "export", "rustup":
		default:
			// A path can name a script of the project instead of the command.
			if strings.Contains(words[0], "/") || !isPackageOrMetadataCommand(words[0]) {
				return false
			}
		}
	}
	return built
}

// commandWords splits a simple command and drops leading KEY=VAL assignments.
func commandWords(segment string) []string {
	words := strings.Fields(segment)
	for len(words) > 0 && strings.Contains(words[0], "=") && !strings.HasPrefix(words[0], "-") {
		words = words[1:]
	}
	return words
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

// runIsPurePackageOrMetadata returns true only when a shell RUN consists
// strictly of safe OS package-manager / file-metadata commands with no
// subshells, pipes, redirections, or arbitrary executables.
func runIsPurePackageOrMetadata(c *instructions.RunCommand) bool {
	if !c.PrependShell || len(c.CmdLine) == 0 {
		return false
	}
	script := strings.TrimSpace(strings.Join(c.CmdLine, " "))
	if script == "" || strings.ContainsAny(script, "|><`$") || strings.Contains(script, "||") {
		return false
	}
	for _, raw := range strings.Split(script, "\n") {
		parts := splitShellAndOrSemi(raw)
		if parts == nil {
			return false
		}
		for _, seg := range parts {
			if words := commandWords(seg); len(words) > 0 && !isPackageOrMetadataCommand(words[0]) {
				return false
			}
		}
	}
	return true
}

func isPackageOrMetadataCommand(name string) bool {
	switch path.Base(name) {
	case "apk", "apt", "apt-get", "dpkg", "ln", "chmod", "chown", "chgrp",
		"mkdir", "rm", "cp", "mv", "touch", "true", "echo", "printf", "set",
		"install", "adduser", "addgroup", "useradd", "groupadd", "update-ca-certificates":
		return true
	}
	return false
}
