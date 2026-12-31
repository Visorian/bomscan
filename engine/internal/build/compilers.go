package build

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"github.com/Visorian/bomscan/engine/internal/shim"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"golang.org/x/sys/unix"
)

// stubSource is a RUN whose stubs may be in a filesystem.
type stubSource struct {
	run string // The shim.RunID in this build.
	// id is the shim.RunID in the stubs. It differs if a build of another Dockerfile
	// wrote the snapshot, and is empty for unknown stubs in a cache mount of the RUN.
	id string
}

// stepFailure is an instruction that failed while it ran, so a stub can be the reason.
type stepFailure struct {
	err     error
	stubbed bool     // The RUN wrote stubs itself.
	needs   []string // See shim.ReadState.
}

func (f *stepFailure) Error() string { return f.err.Error() }
func (f *stepFailure) Unwrap() error { return f.err }

func asStepFailure(err error) error {
	if _, ok := errors.AsType[*stepFailure](err); ok || err == nil {
		return err
	}
	return &stepFailure{err: err}
}

// compilersNeeded ends an attempt to build with stubs. The next one compiles in runs.
type compilersNeeded struct {
	runs []string
	step string
}

func (n *compilersNeeded) Error() string { return n.step + " may need a program that was not compiled" }

// stubsBefore returns the RUNs whose stubs an instruction can see or copy.
func (e *engine) stubsBefore(run string, s state, command instructions.Command) []stubSource {
	stubs := slices.Clone(s.Stubs)
	addStage := func(name string) {
		if index, ok := e.recipe.StageIndex(name); ok && name != "" {
			stubs = append(stubs, e.states[index].Stubs...)
		}
	}
	switch c := command.(type) {
	case *instructions.CopyCommand:
		addStage(c.From)
	case *instructions.RunCommand:
		for _, m := range instructions.GetMounts(c) {
			addStage(m.From)
			if m.Type != instructions.MountTypeCache || e.compiles(run) {
				continue // A RUN that compiles removes the stubs first.
			}
			if _, err := os.Stat(stubsMarker(e.cacheMount(m))); err == nil {
				e.shimMu.Lock()
				stubs = append(append(stubs, e.stubs...), stubSource{run: run})
				e.shimMu.Unlock()
			}
		}
	}
	slices.SortFunc(stubs, func(a, b stubSource) int { return cmp.Or(cmp.Compare(a.run, b.run), cmp.Compare(a.id, b.id)) })
	return slices.Compact(stubs)
}

// compilersFor returns the RUNs that have to compile because an instruction failed. It
// returns none if no stub can be the reason.
func (e *engine) compilersFor(run string, s state, command instructions.Command, err error) (runs []string) {
	failure, ok := errors.AsType[*stepFailure](err)
	if !ok {
		return nil
	}
	if _, ok := command.(*instructions.CopyCommand); ok {
		s.Stubs = nil // A COPY only reads its source.
	}
	stubs := e.stubsBefore(run, s, command)
	if failure.stubbed {
		stubs = append(stubs, stubSource{run, run})
	}
	add := func(match func(stubSource) bool) {
		for _, stub := range stubs {
			if match(stub) && !e.compiles(stub.run) && !slices.Contains(runs, stub.run) {
				runs = append(runs, stub.run)
			}
		}
	}
	if !slices.Contains(failure.needs, "") {
		add(func(stub stubSource) bool { return stub.id != "" && slices.Contains(failure.needs, stub.id) })
	}
	if len(runs) == 0 {
		add(func(stubSource) bool { return true })
	}
	return runs
}

// compiles reports whether a RUN gets no compiler shims, as with --no-shims.
func (e *engine) compiles(run string) bool {
	return e.options.Strict || e.options.NoShims || e.compile[run]
}

// compilersFile names the RUNs of a Dockerfile target that need a compiler. Its content
// identifies the Dockerfile, since every checkout can have another path.
func compilersFile(options Options, dockerfile []byte) string {
	return filepath.Join(options.Cache, "compilers", sum(append(slices.Clone(dockerfile), "\n"+options.Target...)))
}

// readCompilers returns no RUN if the file is missing or damaged, which costs a retry.
func readCompilers(file string) map[string]bool {
	compile := make(map[string]bool)
	var runs []string
	if data, err := os.ReadFile(file); err == nil && json.Unmarshal(data, &runs) == nil {
		for _, run := range runs {
			compile[run] = true
		}
	}
	return compile
}

func writeCompilers(file string, compile map[string]bool) error {
	data, err := json.Marshal(slices.Sorted(maps.Keys(compile)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	return cachefs.WriteFile(file, data, 0o644)
}

// mountShims adds the compiler shims to a RUN and, if it can write or see stubs, what they
// need to report. It returns the directory for reports, and whether earlier RUNs left stubs.
func (e *engine) mountShims(root string, s state, command *instructions.RunCommand, runID string, cargoUses *shim.CargoUses, text string, spec *kernel.RunSpec) (stateDir string, exposed bool, err error) {
	exposed = len(e.stubsBefore(runID, s, command)) > 0
	var compilers []string
	if !e.compiles(runID) {
		compilers = detectImageTools(root, spec.Env, "go", "cargo")
	}
	if len(compilers) == 0 && !exposed {
		return "", false, nil
	}
	hidden, err := hidesShims(root, command)
	if err != nil {
		return "", exposed, err
	}
	readers := detectImageTools(root, spec.Env, shim.ELFReaders...)
	stubs := len(compilers) > 0 && shim.CurrentArchSupported()
	if hidden || shim.BypassesReaders(text, readers) {
		if exposed {
			return "", exposed, &stepFailure{err: errors.New("a command can read a program that was not compiled"), needs: []string{""}}
		}
		stubs = false
	}
	if hidden {
		return "", exposed, nil
	}
	if !stubs && !exposed {
		readers = nil
	}
	if tools := append(slices.Clone(compilers), readers...); len(tools) > 0 {
		shimDir, err := shim.PrepareToolsDir(e.options.Cache, tools)
		if err != nil {
			return "", exposed, fmt.Errorf("prepare compiler shims: %w", err)
		}
		spec.Mounts = append(spec.Mounts, kernel.Mount{Source: shimDir, Target: shim.MountDir, ReadOnly: true})
		spec.Env = prependPathEnv(spec.Env, shim.MountDir)
	}
	selfExe, err := os.Executable()
	if err != nil {
		return "", exposed, fmt.Errorf("locate engine executable: %w", err)
	}
	spec.Mounts = append(spec.Mounts, kernel.Mount{Source: selfExe, Target: shim.EngineMountPath, ReadOnly: true})
	if !stubs && !exposed {
		return "", exposed, nil
	}
	stateDir, err = os.MkdirTemp(e.workspace, "shim-state-")
	if err != nil {
		return "", exposed, fmt.Errorf("create shim state dir: %w", err)
	}
	// RUN can have any user.
	if err := os.Chmod(stateDir, 0777|os.ModeSticky); err != nil {
		return "", exposed, err
	}
	spec.Mounts = append(spec.Mounts, kernel.Mount{Source: stateDir, Target: shim.StateMountDir})
	if !stubs {
		return stateDir, exposed, nil
	}
	spec.Env = setEnv(spec.Env, shim.EnvRunID, runID, false)
	if slices.Contains(compilers, "go") {
		spec.Env = setEnv(spec.Env, shim.EnvGoStub, "1", false)
	}
	if slices.Contains(compilers, "cargo") && cargoUses != nil {
		uses := *cargoUses
		for _, m := range instructions.GetMounts(command) {
			uses.Mounts = append(uses.Mounts, m.Target)
		}
		value, err := json.Marshal(uses)
		if err != nil {
			return "", exposed, err
		}
		spec.Env = setEnv(spec.Env, shim.EnvCargoUses, string(value), false)
	}
	return stateDir, exposed, nil
}

// hidesShims reports whether a mount of the RUN covers the paths of the shims.
func hidesShims(root string, command *instructions.RunCommand) (bool, error) {
	image, err := rootfs.Open(root)
	if err != nil {
		return false, err
	}
	defer image.Close()
	for _, m := range instructions.GetMounts(command) {
		if m.Target == "" {
			continue // Only a secret can have none, and it is never mounted.
		}
		rel, err := image.Resolve(m.Target, true)
		if err != nil {
			return false, err
		}
		if rel == "." || strings.HasPrefix(rel, ".bomscan-") {
			return true, nil
		}
	}
	return false, nil
}

// stopOnReport cancels a RUN once a command needs a program that was not compiled. A
// script could otherwise wait for that program forever.
func stopOnReport(ctx context.Context, stop context.CancelFunc, stateDir string, exposed bool) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if stubbed, needs, _ := shim.ReadState(stateDir); len(needs) > 0 && (stubbed || exposed) {
				stop()
				return
			}
		}
	}
}

// stubsMarker is a file that exists while a cache mount can contain stubs.
func stubsMarker(cacheMount string) string { return cacheMount + ".stubs" }

// markStubs notes that a RUN with these cache mounts could have put stubs there.
func markStubs(cacheMounts []string) (err error) {
	for _, directory := range cacheMounts {
		err = errors.Join(err, os.WriteFile(stubsMarker(directory), nil, 0o644))
	}
	return err
}

// removeStubs prepares cache mounts for a RUN that compiles, since a script can keep a
// program that it finds there. The caller holds the locks of the caches.
func removeStubs(cacheMounts []string) error {
	for _, directory := range cacheMounts {
		marker := stubsMarker(directory)
		if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() {
				return err
			}
			if _, ok := shim.StubRun(name); ok {
				return os.Remove(name)
			}
			return nil
		})
		if err == nil {
			err = os.Remove(marker)
		}
		if err != nil {
			return fmt.Errorf("remove stubs from a cache mount: %w", err)
		}
	}
	return nil
}

// removeSince deletes what a failed attempt wrote to cache mounts, so that no later RUN
// takes a partial result for a finished one. The caller holds the locks of the caches.
func removeSince(cacheMounts []string, start unix.StatxTimestamp) error {
	since := func(t unix.StatxTimestamp) bool {
		return t.Sec > start.Sec || t.Sec == start.Sec && t.Nsec >= start.Nsec
	}
	for _, directory := range cacheMounts {
		if err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || name == directory {
				return err
			}
			var stat unix.Statx_t
			if err := unix.Statx(unix.AT_FDCWD, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_CTIME|unix.STATX_BTIME, &stat); err != nil {
				return err
			}
			written := stat.Ctime
			if entry.IsDir() && stat.Mask&unix.STATX_BTIME != 0 {
				written = stat.Btime // A new file changes the directory around it too.
			}
			if !since(written) {
				return nil
			}
			if err := os.RemoveAll(name); err != nil || !entry.IsDir() {
				return err
			}
			return fs.SkipDir
		}); err != nil {
			return fmt.Errorf("remove partial results from a cache mount: %w", err)
		}
	}
	return nil
}

// fileClock returns the time that the filesystem of directory gives a new file.
func fileClock(directory string) (unix.StatxTimestamp, error) {
	var stat unix.Statx_t
	file, err := os.CreateTemp(directory, "clock-")
	if err != nil {
		return stat.Ctime, err
	}
	err = unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_CTIME, &stat)
	return stat.Ctime, errors.Join(err, file.Close(), os.Remove(file.Name()))
}
