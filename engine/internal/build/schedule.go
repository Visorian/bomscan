package build

import (
	"context"
	"errors"
	"io"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

// DefaultStageConcurrency bounds how many independent Dockerfile stages run
// concurrently inside one target build.
var DefaultStageConcurrency = min(max(runtime.GOMAXPROCS(0)/2, 2), 8)

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func newSyncWriter(w io.Writer) *syncWriter {
	if w == nil {
		w = io.Discard
	}
	return &syncWriter{w: w}
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type stageTask struct {
	stage, start, end int
	resume            bool
}

// A stage can prepare its own filesystem before it reads another stage.
// Split once, at the first cross-stage instruction. Keep the original stage
// ID for the last task so consumers can only see the finished filesystem.
func scheduleStages(r *recipe.Recipe, plan *recipe.StagePlan) ([]stageTask, []int, map[int][]int) {
	tasks := make([]stageTask, len(r.Stages))
	order := make([]int, 0, len(plan.Order))
	deps := make(map[int][]int, len(plan.Order))
	lastByCache := make(map[string]int)
	lastDynamic := -1

	for _, stageIdx := range plan.Order {
		var stageDeps []int
		if parent, ok := r.BaseStage(stageIdx); ok {
			stageDeps = append(stageDeps, parent)
		}
		addDep := func(dep int) {
			if dep == stageIdx || slices.Contains(stageDeps, dep) {
				return
			}
			stageDeps = append(stageDeps, dep)
		}

		var cacheIDs []string
		dynamicCache := false
		cmds := r.Stages[stageIdx].Commands
		firstRead := len(cmds)
		for i, command := range cmds {
			if cp, ok := command.(*instructions.CopyCommand); ok && cp.From != "" {
				firstRead = min(firstRead, i)
			}
			runCmd, ok := command.(*instructions.RunCommand)
			if !ok {
				continue
			}
			if runCmd.Expand(func(value string) (string, error) { return value, nil }) != nil {
				dynamicCache = true // Its mounts are unknown until variables are expanded.
			}
			for _, m := range instructions.GetMounts(runCmd) {
				if m.From != "" {
					firstRead = min(firstRead, i)
				}
				if m.Type != instructions.MountTypeCache {
					continue
				}
				if strings.Contains(m.CacheID, "$") || strings.Contains(m.Target, "$") {
					dynamicCache = true
					continue
				}
				id := m.CacheID
				if id == "" {
					id = path.Clean(m.Target)
				}
				cacheIDs = append(cacheIDs, id)
			}
		}

		if dynamicCache {
			if lastDynamic >= 0 {
				addDep(lastDynamic)
			}
			for _, prev := range lastByCache {
				addDep(prev)
			}
			lastDynamic = stageIdx
			clear(lastByCache)
		} else if len(cacheIDs) > 0 {
			if lastDynamic >= 0 {
				addDep(lastDynamic)
			}
			slices.Sort(cacheIDs)
			cacheIDs = slices.Compact(cacheIDs)
			for _, id := range cacheIDs {
				if prev, ok := lastByCache[id]; ok {
					addDep(prev)
				}
				lastByCache[id] = stageIdx
			}
		}

		task := stageTask{stage: stageIdx, end: len(cmds)}
		if firstRead < len(cmds) {
			// Cache writers still wait for the previous writer's entire stage,
			// even if it is also a source for a later COPY or bind mount.
			prefix := len(tasks)
			tasks = append(tasks, stageTask{stage: stageIdx, end: firstRead})
			order = append(order, prefix)
			deps[prefix] = stageDeps
			stageDeps = append([]int{prefix}, plan.Dependencies[stageIdx]...)
			task.start = firstRead
			task.resume = true
		}
		tasks[stageIdx] = task
		order = append(order, stageIdx)
		deps[stageIdx] = stageDeps
	}
	return tasks, order, deps
}

type stageResult[T any] struct {
	index int
	value T
	err   error
}

// runStageDAG executes reachable stages respecting deps and a concurrency cap.
// A stage's result is delivered to publish before any dependent stage starts.
// On cancellation or failure, siblings are cancelled and joined before return. After
// a compilersNeeded error they finish instead, because the next attempt reuses them.
// cleanup is invoked for every completed stage value that arrives after an
// error (or if publish itself fails), ensuring no stage resource leaks.
func runStageDAG[T any](
	ctx context.Context,
	order []int,
	deps map[int][]int,
	limit int,
	run func(context.Context, int) (T, error),
	publish func(int, T),
	cleanup func(T) error,
) error {
	if len(order) == 0 {
		return nil
	}
	if limit <= 0 {
		limit = DefaultStageConcurrency
	}
	orderPos := make(map[int]int, len(order))
	remaining := make(map[int]int, len(order))
	dependents := make(map[int][]int, len(order))
	var ready []int

	for pos, stageIdx := range order {
		orderPos[stageIdx] = pos
	}
	for _, stageIdx := range order {
		stageDeps := deps[stageIdx]
		remaining[stageIdx] = len(stageDeps)
		if len(stageDeps) == 0 {
			ready = append(ready, stageIdx)
		}
		for _, dep := range stageDeps {
			dependents[dep] = append(dependents[dep], stageIdx)
		}
	}

	sortReady := func() {
		slices.SortFunc(ready, func(a, b int) int { return orderPos[a] - orderPos[b] })
	}
	sortReady()

	stageCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan stageResult[T], len(order))
	inFlight := 0
	var firstErr error
	var cleanupErr error
	var needed *compilersNeeded

	launchReady := func() {
		for firstErr == nil && needed == nil && stageCtx.Err() == nil && inFlight < limit && len(ready) > 0 {
			next := ready[0]
			ready = ready[1:]
			inFlight++
			go func(index int) {
				val, err := run(stageCtx, index)
				done <- stageResult[T]{index: index, value: val, err: err}
			}(next)
		}
	}

	launchReady()
	if inFlight == 0 && firstErr == nil {
		return stageCtx.Err()
	}

	for inFlight > 0 {
		res := <-done
		inFlight--
		if res.err != nil {
			need, ok := errors.AsType[*compilersNeeded](res.err)
			switch {
			case firstErr != nil:
			case !ok:
				firstErr = res.err
				cancel()
			case needed == nil:
				needed = need
			default:
				needed.runs = append(needed.runs, need.runs...)
			}
			continue
		}
		if firstErr != nil || stageCtx.Err() != nil {
			if cleanup != nil {
				cleanupErr = errors.Join(cleanupErr, cleanup(res.value))
			}
			continue
		}
		publish(res.index, res.value)
		for _, dep := range dependents[res.index] {
			remaining[dep]--
			if remaining[dep] == 0 {
				ready = append(ready, dep)
			}
		}
		sortReady()
		launchReady()
	}

	if firstErr != nil {
		return errors.Join(firstErr, cleanupErr)
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, cleanupErr)
	}
	if needed != nil {
		return errors.Join(needed, cleanupErr)
	}
	return cleanupErr
}
