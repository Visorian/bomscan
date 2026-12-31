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

// omitCopies clears the source stage of each COPY that only brings files into a directory
// of a Go project, such as a web UI. A stub does not contain them. It returns the plan
// without the stages that nothing else needs, and the shim.RunID of each such COPY.
func omitCopies(r *recipe.Recipe, target string, plan *recipe.StagePlan, compiles func(run string) bool) (*recipe.StagePlan, map[string]bool, error) {
	omitted := make(map[string]bool)
	for _, idx := range plan.Order {
		if idx == plan.Order[len(plan.Order)-1] || slices.ContainsFunc(plan.Order, func(stage int) bool {
			parent, ok := r.BaseStage(stage)
			return ok && parent == idx
		}) {
			continue
		}
		commands := r.Stages[idx].Commands
		builds := false
	stage:
		for i := len(commands) - 1; i >= 0; i-- {
			run := shim.RunID(idx, i)
			switch c := commands[i].(type) {
			case *instructions.RunCommand:
				only, build := buildsGo(c)
				if !only || compiles(run) {
					break stage
				}
				builds = builds || build
			case *instructions.CopyCommand:
				if builds && c.From != "" && !compiles(run) && inProject(commands[:i], c.DestPath) {
					omitted[run], c.From = true, ""
				}
			}
		}
	}
	if len(omitted) == 0 {
		return plan, nil, nil
	}
	pruned, err := r.PlanGraph(target)
	if err != nil {
		return nil, nil, err
	}
	unneeded := func(stage int) bool { return !slices.Contains(pruned.Order, stage) }
	// A stage can also need what another one left in a cache mount.
	tasks, _, needs := scheduleStages(r, &recipe.StagePlan{Order: plan.Order, Dependencies: pruned.Dependencies})
	for task, needed := range needs {
		if !unneeded(tasks[task].stage) && slices.ContainsFunc(needed, func(task int) bool { return unneeded(tasks[task].stage) }) {
			return plan, omitted, nil
		}
	}
	// The order decides which stage first uses a cache mount.
	pruned.Order = slices.DeleteFunc(slices.Clone(plan.Order), unneeded)
	return pruned, omitted, nil
}

// inProject reports whether a COPY after these commands creates a directory below the
// working directory. Elsewhere, its files can be tools or modules.
func inProject(before []instructions.Command, dest string) bool {
	for _, command := range before {
		if c, ok := command.(*instructions.WorkdirCommand); ok {
			dest = strings.TrimPrefix(dest, c.Path+"/")
		}
	}
	dest = path.Clean(dest)
	return !path.IsAbs(dest) && !strings.ContainsAny(dest, "$.")
}

var goBuildCommand = regexp.MustCompile(`^\s*(\w+=\S*\s+)*((make|go\s+(build|install))|go\s+version|cd|chmod|chown|mkdir)(\s|$)`)

// buildsGo reports whether a RUN stops at the first failure and runs nothing but make and
// Go builds, and whether it runs one. Other commands could take files from the directory
// of an omitted COPY, or do without them.
func buildsGo(c *instructions.RunCommand) (only, builds bool) {
	if !c.PrependShell || len(c.Files) > 0 {
		return false, false
	}
	for command := range strings.SplitSeq(strings.Join(c.CmdLine, " "), "&&") {
		words := goBuildCommand.FindStringSubmatch(command)
		if words == nil || strings.ContainsAny(command, ";&|<>`(") {
			return false, false
		}
		builds = builds || words[3] != ""
	}
	return true, builds
}
