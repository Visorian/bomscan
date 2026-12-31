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
	"path"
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
	// id is the stubID in the stubs. Another Dockerfile can have written the snapshot. It
	// is empty for a RUN that can have copied any stub from a cache mount.
	id string
}

// stubID names a RUN in its stubs. It differs in every Dockerfile, but not in every build:
// a stub with other bytes would repeat each step after a COPY of it.
func (e *engine) stubID(run string) string { return run + "@" + e.dockerfileSum[:16] }

// noteStubs returns what the RUN of a state adds to its stubs. Other RUNs can find them in
// a cache mount.
func (e *engine) noteStubs(run string, s state) (stubs []stubSource) {
	if s.StubID != "" {
		stubs = append(stubs, stubSource{run, s.StubID})
	}
	if s.SawStubs {
		stubs = append(stubs, stubSource{run: run})
	}
	e.shimMu.Lock()
	defer e.shimMu.Unlock()
	e.stubs = append(e.stubs, stubs...)
	return stubs
}

// stepFailure is an instruction that failed while it ran, so a stub can be the reason.
type stepFailure struct {
	err      error
	stubbed  bool     // The RUN wrote stubs itself.
	sawStubs bool     // See state.SawStubs.
	needs    []string // See shim.ReadState.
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

// stubsBefore returns the RUNs whose stubs an instruction can see or copy, except in
// cache mounts.
func (e *engine) stubsBefore(s state, command instructions.Command) []stubSource {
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
		}
	}
	slices.SortFunc(stubs, func(a, b stubSource) int { return cmp.Or(cmp.Compare(a.run, b.run), cmp.Compare(a.id, b.id)) })
	return slices.Compact(stubs)
}

// createEmptyDir replaces a COPY that is left out.
func (s *state) createEmptyDir(root, dest string, link bool) error {
	image, err := rootfs.Open(root)
	if err != nil {
		return err
	}
	defer image.Close()
	dir, err := image.Resolve(dest, true)
	if err != nil {
		return err
	}
	dirs := map[string]string{s.StubID: path.Join("/", dir)}
	maps.Copy(dirs, s.EmptyDirs)
	s.EmptyDirs = dirs
	if link && "/"+dir != dest {
		return s.missesFiles("COPY --link replaces a link")
	}
	err = image.Root.MkdirAll(dir, 0o755)
	if err == nil {
		err = image.Root.WriteFile(path.Join(dir, emptyDirFile), nil, 0o644)
	}
	if err != nil {
		return s.missesFiles(err.Error()) // The COPY can be of a file.
	}
	return nil
}

// missesFiles brings back each omitted COPY of a stage.
func (s state) missesFiles(reason string) error {
	// The step of the last one is not in the stubs of the stage yet.
	return &stepFailure{err: errors.New(reason), stubbed: s.StubID != "", needs: slices.Sorted(maps.Keys(s.EmptyDirs))}
}

// checkDest fails if an instruction works below the directory of an omitted COPY, where it
// could follow a link of the other stage.
func (s state) checkDest(command instructions.Command) error {
	dest := s.Config.WorkingDir
	switch c := command.(type) {
	case *instructions.CopyCommand:
		dest = imagePath(dest, c.DestPath)
	case *instructions.AddCommand:
		dest = imagePath(dest, c.DestPath)
	}
	for _, dir := range s.EmptyDirs {
		if strings.HasPrefix(dest, dir+"/") {
			return s.missesFiles(dest + " can be behind a link of another stage")
		}
	}
	return nil
}

// checkGoFiles fails if an omitted COPY could have added files to a Go package.
func checkGoFiles(image *rootfs.FS, s state) error {
	for _, dir := range s.EmptyDirs {
		err := fs.WalkDir(image.Root.FS(), dir[1:], func(name string, entry fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err == nil && (path.Ext(name) == ".go" || entry.Name() == "go.mod") {
				return s.missesFiles("a Go package can miss files of another stage")
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// checkSources fails if a COPY or mount reads files of a stage that an omitted COPY can have
// changed. Only a stub, or what no build after that COPY wrote, is surely complete.
func (e *engine) checkSources(command instructions.Command) error {
	switch c := command.(type) {
	case *instructions.CopyCommand:
		return e.checkSource(c.From, c.SourcePaths...)
	case *instructions.RunCommand:
		for _, m := range instructions.GetMounts(c) {
			if err := e.checkSource(m.From, rootfs.Literal(m.Source)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *engine) checkSource(from string, sources ...string) error {
	index, ok := e.recipe.StageIndex(from)
	if from == "" || !ok || len(e.states[index].EmptyDirs) == 0 {
		return nil
	}
	s := e.states[index]
	root, err := e.stageRoot(index)
	if err != nil {
		return err
	}
	image, err := rootfs.Open(root)
	if err != nil {
		return err
	}
	defer image.Close()
	complete := func(source string) (bool, error) {
		dir, name := path.Split(path.Clean("/" + source)[1:])
		if strings.ContainsAny(dir, rootfs.GlobCharacters) {
			return false, nil
		}
		if i := strings.IndexAny(name, rootfs.GlobCharacters); i == 0 {
			name = "" // Any name can be missing.
		} else if i > 0 {
			if _, err := image.Root.Lstat(dir + emptyDirFile); !errors.Is(err, fs.ErrNotExist) {
				return false, err
			}
		}
		matches, err := rootfs.ExpandGlob(image, path.Join(dir, name))
		if err != nil {
			return false, err
		}
		for _, match := range matches {
			resolved, err := image.Resolve(match, true)
			if err != nil {
				return false, err
			}
			resolved = path.Join("/", resolved)
			for _, dir := range s.EmptyDirs {
				if pathsOverlap(resolved, dir) {
					return false, nil
				}
			}
			for _, layer := range s.BuildLayers {
				if !onlyStub(layer, resolved) {
					return false, nil
				}
			}
		}
		return len(matches) > 0, nil
	}
	for _, source := range sources {
		if ok, err := complete(source); err != nil {
			return err
		} else if !ok {
			return s.missesFiles(source + " can miss files of another stage")
		}
	}
	return nil
}

// onlyStub reports whether a layer has nothing or a stub at a path.
func onlyStub(layer, name string) bool {
	image, err := rootfs.Open(layer)
	if err != nil {
		return false
	}
	defer image.Close()
	info, err := image.Root.Lstat(strings.TrimPrefix(name, "/"))
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if !info.Mode().IsRegular() {
		return false
	}
	_, stub := shim.StubRun(filepath.Join(layer, name))
	return stub
}

// compilersFor returns the RUNs that have to compile because an instruction failed. It
// returns none if no stub can be the reason.
func (e *engine) compilersFor(run string, s state, command instructions.Command, err error) (runs []string) {
	failure, ok := errors.AsType[*stepFailure](err)
	if !ok {
		return nil
	}
	if _, ok := command.(*instructions.CopyCommand); ok && len(failure.needs) == 0 {
		s.Stubs = nil // A COPY only reads its source.
	}
	stubs := e.stubsBefore(s, command)
	if failure.stubbed {
		stubs = append(stubs, stubSource{run, e.stubID(run)})
	}
	if failure.sawStubs {
		stubs = append(stubs, stubSource{run: run})
	}
	add := func(stubs []stubSource, match func(stubSource) bool) {
		for _, stub := range stubs {
			if match(stub) && !e.compiles(stub.run) && !slices.Contains(runs, stub.run) {
				runs = append(runs, stub.run)
			}
		}
	}
	copied := func(stub stubSource) bool { return stub.id == "" }
	all := stubs
	if slices.ContainsFunc(stubs, copied) {
		e.shimMu.Lock()
		all = slices.Concat(stubs, e.stubs)
		e.shimMu.Unlock()
	}
	if len(failure.needs) > 0 && !slices.Contains(failure.needs, "") {
		add(all, func(stub stubSource) bool { return slices.Contains(failure.needs, stub.id) })
		if len(runs) == 0 {
			// That RUN compiles already, but another one still has a copy of the stub.
			add(stubs, copied)
		}
	}
	if len(runs) == 0 {
		add(all, func(stubSource) bool { return true })
	}
	return runs
}

// compiles reports whether a RUN gets no compiler shims, as with --no-shims.
func (e *engine) compiles(run string) bool {
	return e.options.Strict || e.options.NoShims || e.compile[run]
}

// compilersName identifies a Dockerfile target in the list of RUNs that need a compiler.
// It depends on the content, since every checkout can have another path.
func compilersName(options Options, dockerfile []byte) string {
	return sum(append(slices.Clone(dockerfile), "\n"+options.Target...))
}

// readCompilers returns no RUN if the file is missing or damaged, which costs a retry.
func readCompilers(cache, name string) map[string]bool {
	compile := make(map[string]bool)
	var runs []string
	if data, err := os.ReadFile(filepath.Join(cache, "compilers", name)); err == nil && json.Unmarshal(data, &runs) == nil {
		for _, run := range runs {
			compile[run] = true
		}
	}
	return compile
}

// writeCompilers adds to what other builds stored since this one read the list.
func writeCompilers(ctx context.Context, cache, name string, compile map[string]bool) error {
	unlock, err := cachefs.Lock(ctx, filepath.Join(cache, "locks", "compilers-"+name))
	if err != nil {
		return err
	}
	defer unlock()
	all := readCompilers(cache, name)
	maps.Copy(all, compile)
	data, err := json.Marshal(slices.Sorted(maps.Keys(all)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(cache, "compilers"), 0o755); err != nil {
		return err
	}
	return cachefs.WriteFile(filepath.Join(cache, "compilers", name), data, 0o644)
}

// mountShims adds the compiler shims to a RUN and, if it can write or see stubs, what they
// need to report. exposed tells whether earlier RUNs left stubs. It returns the directory
// for reports.
func (e *engine) mountShims(root string, command *instructions.RunCommand, runID string, cargoUses []string, text string, exposed bool, spec *kernel.RunSpec) (stateDir string, err error) {
	var compilers []string
	if !e.compiles(runID) {
		compilers = detectImageTools(root, spec.Env, "go", "cargo")
	} else if e.cratesCfg.Enabled() {
		compilers = detectImageTools(root, spec.Env, "cargo")
	}
	if len(compilers) == 0 && !exposed {
		return "", nil
	}
	hidden, err := hidesShims(root, command)
	if err != nil {
		return "", err
	}
	readers := detectImageTools(root, spec.Env, shim.ELFReaders...)
	stubs := len(compilers) > 0 && !e.compiles(runID) && shim.CurrentArchSupported()
	if hidden || shim.BypassesReaders(text, readers) {
		if exposed {
			return "", &stepFailure{err: errors.New("a command can read a program that was not compiled"), needs: []string{""}}
		}
		stubs = false
	}
	if hidden {
		return "", nil
	}
	if !stubs && !exposed {
		readers = nil
	}
	if tools := append(slices.Clone(compilers), readers...); len(tools) > 0 {
		shimDir, err := shim.PrepareToolsDir(e.options.Cache, tools)
		if err != nil {
			return "", fmt.Errorf("prepare compiler shims: %w", err)
		}
		spec.Mounts = append(spec.Mounts, kernel.Mount{Source: shimDir, Target: shim.MountDir, ReadOnly: true})
		spec.Env = prependPathEnv(spec.Env, shim.MountDir)
	}
	crates := e.cratesCfg.Enabled() && slices.Contains(compilers, "cargo")
	if crates {
		proxy, err := e.cratesProxy()
		if err != nil {
			return "", err
		}
		spec.Env = append(spec.Env, shim.EnvCratesProxy+"="+proxy.URL(), shim.EnvCratesCert+"="+proxy.Certificate())
		if e.compiles(runID) {
			spec.Env = setEnv(spec.Env, shim.EnvCompile, "1", false)
		}
	}
	selfExe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate engine executable: %w", err)
	}
	spec.Mounts = append(spec.Mounts, kernel.Mount{Source: selfExe, Target: shim.EngineMountPath, ReadOnly: true})
	if !stubs && !exposed && !crates {
		return "", nil
	}
	stateDir, err = os.MkdirTemp(e.workspace, "shim-state-")
	if err != nil {
		return "", fmt.Errorf("create shim state dir: %w", err)
	}
	// RUN can have any user.
	if err := os.Chmod(stateDir, 0777|os.ModeSticky); err != nil {
		return "", err
	}
	spec.Mounts = append(spec.Mounts, kernel.Mount{Source: stateDir, Target: shim.StateMountDir})
	if !stubs {
		return stateDir, nil
	}
	spec.Env = setEnv(spec.Env, shim.EnvRunID, e.stubID(runID), false)
	if slices.Contains(compilers, "go") {
		spec.Env = setEnv(spec.Env, shim.EnvGoStub, "1", false)
	}
	if slices.Contains(compilers, "cargo") {
		value, err := json.Marshal(cargoUses)
		if err != nil {
			return "", err
		}
		spec.Env = setEnv(spec.Env, shim.EnvCargoUses, string(value), false)
	}
	return stateDir, nil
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
			if stubbed, _, needs, _ := shim.ReadState(stateDir); len(needs) > 0 && (stubbed || exposed) {
				stop()
				return
			}
		}
	}
}

// stubsMarker is a file that exists while a cache mount can contain stubs.
func stubsMarker(cacheMount string) string { return cacheMount + ".stubs" }

func hasStubs(cacheMount string) bool {
	_, err := os.Stat(stubsMarker(cacheMount))
	return err == nil
}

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
		if !hasStubs(directory) {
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
			err = os.Remove(stubsMarker(directory))
		}
		if err != nil {
			return fmt.Errorf("remove stubs from a cache mount: %w", err)
		}
	}
	return nil
}

// removeSince deletes the files that a failed attempt created or wrote to in cache mounts,
// so that no later RUN takes a partial result for a finished one. A build has to work
// without them, since a cache can be empty. The caller holds the locks of the caches.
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
			if err := unix.Statx(unix.AT_FDCWD, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MTIME|unix.STATX_CTIME|unix.STATX_BTIME, &stat); err != nil {
				return err
			}
			created := stat.Btime
			if stat.Mask&unix.STATX_BTIME == 0 {
				created = stat.Ctime // The filesystem does not tell, so delete too much.
			}
			// The time of a directory also changes with its entries.
			if !since(created) && (entry.IsDir() || !since(stat.Mtime)) {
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
