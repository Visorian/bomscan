package build

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/depcache"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/oci"
	"github.com/Visorian/bomscan/engine/internal/provenance"
	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"github.com/Visorian/bomscan/engine/internal/shim"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
	"github.com/moby/patternmatcher"
	"golang.org/x/sys/unix"
)

var errWarmMiss = errors.New("warm precheck cache miss")

// Cache-key markers. Each one versions what an existing cache entry was built
// with: a base under bases/<key> or a snapshot under snapshots/<key>. Bump a
// marker, and update TestCacheKeysStayStable, when the behaviour it covers
// changes what the entry contains. A bump drops the entries it covers from
// every existing cache, so leave markers alone for changes that keep the
// produced filesystem the same.
const (
	// baseKeyVersion prefixes the key of an unpacked base image, which hashes
	// the image digest and platform. Bump it when unpacking changes.
	baseKeyVersion = "base-v1"
	// snapshotKeyVersion prefixes every snapshot key, which hashes the parent
	// key, the instruction, its inputs, the markers below and the build-
	// affecting config. Bump it when that layout changes.
	snapshotKeyVersion = "snapshot-v1"
	// userPrimaryGroupMarker is in the key of every step that runs as a USER
	// without a group. Bump it when resolving that user's primary group changes.
	userPrimaryGroupMarker = "user-primary-group-v2"
	// argOverEnvMarker is in the key of every step where an ARG replaces an ENV
	// declared before it. Bump it when the value that such a step sees changes.
	argOverEnvMarker = "arg-over-env-v1"
	// copyTrailingNoChownMarker is in the key of a trailing COPY --chown whose
	// ownership SBOM mode ignores. Bump it when that COPY's ownership handling
	// changes.
	copyTrailingNoChownMarker = "copy-trailing-no-chown-v1"
	// copyChownMarker is in the key of a COPY --chown that names a user without
	// a group. Bump it when COPY resolves that user's primary group differently.
	copyChownMarker = "copy-chown-v2"
	// copyMarker is in the key of every COPY and ADD. Bump it when they write other
	// files, owners or modes for the same inputs.
	copyMarker = "copy-v2"
	// runMarker is in the key of every RUN. Bump it when the way a RUN executes
	// (mounts, environment, namespaces) changes what it leaves behind.
	runMarker = "run-v2"
	// sbomShimMarker is in the key of a RUN with SBOM-mode compiler shims (not
	// --strict or --no-shims, and not one that needs a compiler). The key hashes
	// neither the shim scripts nor the engine binary, so any change in shim
	// behaviour needs a bump.
	sbomShimMarker = "sbom-shim-v1"
	// stubMarker is also in the key of a result that can contain stubs, which is known
	// only after the RUN. Engines before it would take such a result for compiled
	// programs. Bump it when the stubs or their reports change.
	stubMarker = "stub-v1"
	// emptyDirMarker is in the key of an omitted COPY.
	emptyDirMarker = "empty-dir-v1"
	// emptyDirFile is in the directory of an omitted COPY, so that a copy of the directory
	// always changes its target.
	emptyDirFile = ".bomscan-empty"
)

type Options struct {
	Context          string
	Dockerfile       string
	Target           string
	Cache            string
	Artifacts        string
	Platform         v1.Platform
	Args             map[string]string
	Log              io.Writer
	StageConcurrency int
	Batch            *BatchCache
	PrecheckedBases  *BaseSelections
	EngineSHA256     string
	Verify           bool
	Strict           bool
	NoShims          bool
	NativeCatalog    bool
	IDMap            kernel.IDMap
	RunNetwork       kernel.Network
	Layers           kernel.Layers
	Bounded          bool
	GoProxyCache     depcache.GoProxyConfig
	CratesCache      depcache.CratesConfig
	TryWarmReuse     func(ctx context.Context, stackKey string, recordPhase func(string, float64)) (digest string, ok bool, err error)
}

type Result struct {
	DockerfileSHA256 string             `json:"dockerfileSha256"`
	Stages           []string           `json:"stages"`
	Bases            map[string]string  `json:"bases"`
	SnapshotSHA256   string             `json:"snapshotSha256"`
	PhaseSeconds     map[string]float64 `json:"phaseSeconds,omitempty"`
	IDMap            kernel.IDMap       `json:"idMap"`
	RunNetwork       kernel.Network     `json:"runNetwork"`
	Layers           kernel.Layers      `json:"layers"`
	Bounded          bool               `json:"bounded,omitempty"`
	// RemappedOwners counts, for each base, the image entries that single mode
	// gave to root instead of their own user or group. "ADD" counts those in archives.
	RemappedOwners map[string]int64 `json:"remappedOwners,omitempty"`
}

// Prepared holds a frozen production rootfs ready for fingerprinting
// and cataloging, or a verified warm reuse result when
// ReusedDigest is non-empty (in which case Root is empty and no final
// evidence mount was created). Callers must call Close after cataloging
// finishes to unmount any root and remove temporary workspace state.
type Prepared struct {
	Root           string
	Layers         []string
	LayerKeys      []string
	ExtraDocuments [][]byte
	Result         Result
	SnapshotMissed bool
	StackKey       string
	ReusedDigest   string
	workspace      string
	closeContext   func() error
	log            *syncWriter
	phaseMu        *sync.Mutex
	closed         bool
}

// RecordPhase adds elapsed seconds to the named build phase and writes a
// timing line to the build log.
func (p *Prepared) RecordPhase(phase string, elapsed float64) {
	p.phaseMu.Lock()
	p.Result.PhaseSeconds[phase] += elapsed
	p.phaseMu.Unlock()
	fmt.Fprintf(p.log, "  timing %s %.6f\n", phase, elapsed)
}

// MaterializeForSyft returns a read-only root directory suitable for Syft
// fallback when auto-mode native cataloging encounters an unsupported ecosystem.
// If ExtraDocuments are present in memory, they are staged into an overlay
// mount under usr/share/sbom/ so Syft includes them cleanly.
func (p *Prepared) MaterializeForSyft() (string, func() error, error) {
	if len(p.ExtraDocuments) == 0 {
		return p.Root, func() error { return nil }, nil
	}
	upper, err := os.MkdirTemp(p.workspace, "syft-evidence-")
	if err != nil {
		return "", nil, err
	}
	root, err := mountLayers(context.Background(), p.Result.Layers, p.workspace, p.Layers, upper)
	if err != nil {
		_ = os.RemoveAll(upper)
		return "", nil, err
	}
	cleanup := func() error {
		return errors.Join(unmount(root), os.RemoveAll(upper))
	}
	fs, err := rootfs.Open(root)
	if err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	if err := fs.MkdirAllExact("usr/share/sbom", 0o755); err != nil {
		_ = fs.Close()
		return "", nil, errors.Join(err, cleanup())
	}
	kernel.ForkLock.RLock()
	defer kernel.ForkLock.RUnlock()
	for i, doc := range p.ExtraDocuments {
		rel := fmt.Sprintf("usr/share/sbom/bomscan-extra-%d.cdx.json", i)
		resolved, err := fs.Resolve(rel, false)
		if err != nil {
			_ = fs.Close()
			return "", nil, errors.Join(err, cleanup())
		}
		f, err := fs.Root.OpenFile(resolved, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			_ = fs.Close()
			return "", nil, errors.Join(err, cleanup())
		}
		_, werr := f.Write(doc)
		cerr := f.Close()
		if err := errors.Join(werr, cerr); err != nil {
			_ = fs.Close()
			return "", nil, errors.Join(err, cleanup())
		}
	}
	if err := fs.Close(); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	if err := freeze(p.Result.Layers, root); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	return root, cleanup, nil
}

// Close unmounts the frozen production root and removes the temporary build
// workspace. It is safe to call more than once.
func (p *Prepared) Close() error {
	if p == nil || p.closed {
		return nil
	}
	p.closed = true
	var err error
	if p.Root != "" {
		err = errors.Join(err, unmount(p.Root))
	}
	if p.workspace != "" {
		err = errors.Join(err, os.RemoveAll(p.workspace))
	}
	if p.closeContext != nil {
		err = errors.Join(err, p.closeContext())
	}
	return err
}

type state struct {
	Layers   []string
	Config   v1.Config
	Args     map[string]string
	Key      string
	CommitID string `json:"CommitID,omitempty"`
	// Remapped is the part of Result.RemappedOwners from the FROM or the
	// instruction that produced this state, without the ones below it.
	Remapped int64 `json:",omitempty"`
	// StubID is in the stubs that the RUN of this state wrote. It is empty without any.
	StubID string `json:",omitempty"`
	// SawStubs is true if the RUN of this state had a cache mount with stubs, which it
	// can have copied.
	SawStubs bool `json:",omitempty"`
	// readUses is true if the RUN of this state looked at its cargo uses.
	readUses bool
	// EmptyDirs has the directory that each omitted COPY left empty, by its StubID.
	EmptyDirs map[string]string `json:",omitempty"`
	// BuildLayers are from the builds after the first omitted COPY.
	BuildLayers []string `json:",omitempty"`
	// Stubs are the RUNs whose stubs Layers can contain.
	Stubs []stubSource `json:"-"`
}

type baseCall struct {
	done   chan struct{}
	state  state
	digest string
	missed bool
	err    error
}

type stageOutput struct {
	state    state
	missed   bool
	remapped int64 // By ADD.
}

type engine struct {
	options       Options
	recipe        *recipe.Recipe
	slice         *sliceAnalysis
	warmCheckOnly bool
	global        map[string]string
	states        []state
	mountMu       sync.Mutex
	roots         []string
	rootKeys      [][]string // See stageKeys.
	mountedRoots  []string
	baseMu        sync.Mutex
	bases         map[string]cachedBase
	baseCalls     map[string]*baseCall
	phaseMu       sync.Mutex
	result        Result
	workspace     string
	context       *rootfs.ContextInputs
	log           *syncWriter
	goProxyCfg    depcache.GoProxyConfig
	cratesCfg     depcache.CratesConfig
	proxyCtx      context.Context
	proxyMu       sync.Mutex
	goProxyInst   *depcache.GoProxy
	cratesInst    *depcache.CratesProxy
	dockerfileSum string
	compile       map[string]bool // The shim.RunID of each RUN that needs a compiler.
	omitted       map[string]bool // See omitCopies.
	shimMu        sync.Mutex
	stubs         []stubSource // Of the instructions so far.
}

func (e *engine) goProxy() (*depcache.GoProxy, error) {
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	if e.goProxyInst != nil {
		return e.goProxyInst, nil
	}
	inst, err := depcache.StartGoProxy(e.proxyCtx, e.goProxyCfg)
	if err != nil {
		return nil, err
	}
	e.goProxyInst = inst
	return inst, nil
}

func (e *engine) cratesProxy() (*depcache.CratesProxy, error) {
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	if e.cratesInst != nil {
		return e.cratesInst, nil
	}
	inst, err := depcache.StartCratesProxy(e.proxyCtx, e.cratesCfg)
	if err != nil {
		return nil, err
	}
	e.cratesInst = inst
	return inst, nil
}

func (e *engine) closeProxies() (err error) {
	e.proxyMu.Lock()
	goProxy, crates := e.goProxyInst, e.cratesInst
	e.goProxyInst, e.cratesInst = nil, nil
	e.proxyMu.Unlock()
	if goProxy != nil {
		e.logProxy("goproxy", goProxy.Stats())
		err = goProxy.Close()
	}
	if crates != nil {
		e.logProxy("crates", crates.Stats())
		err = errors.Join(err, crates.Close())
	}
	return err
}

func (e *engine) logProxy(name string, stats depcache.Stats) {
	if stats.Hits > 0 || stats.Misses > 0 || stats.Passthroughs > 0 {
		fmt.Fprintf(e.log, "dep-cache %s: hits=%d misses=%d passthrough=%d\n",
			name, stats.Hits, stats.Misses, stats.Passthroughs)
	}
}

func (e *engine) stageRoot(index int) (string, error) {
	e.mountMu.Lock()
	defer e.mountMu.Unlock()
	if e.roots[index] != "" {
		return e.roots[index], nil
	}
	e.stageKeys(index)
	root, err := e.mount(context.Background(), e.states[index], "")
	if err != nil {
		return "", err
	}
	e.roots[index] = root
	e.mountedRoots = append(e.mountedRoots, root)
	return root, nil
}

// stageKeys returns the identity that the layers of a stage had before this build first
// read their files. The caller holds mountMu.
func (e *engine) stageKeys(index int) []string {
	if e.rootKeys[index] == nil {
		e.rootKeys[index] = layerCatalogKeys(e.options.Cache, e.states[index].Layers)
	}
	return e.rootKeys[index]
}

// stageUnchanged reports whether these are still the layers in the cache. A mount keeps
// the old files if another build replaces them.
func (e *engine) stageUnchanged(index int) ([]string, bool) {
	e.mountMu.Lock()
	keys := e.stageKeys(index)
	e.mountMu.Unlock()
	return keys, sameLayers(e.options.Cache, e.states[index].Layers, keys)
}

// TryWarmPrecheck checks on the host (without entering Linux user namespaces or
// mounting overlayfs) whether all reachable bases and snapshots already exist
// on disk and satisfy TryWarmReuse. Returns (prepared, true, nil) on a complete
// warm hit, or (nil, false, nil) when a real build inside namespaces is needed.
func TryWarmPrecheck(ctx context.Context, options Options) (*Prepared, bool, error) {
	if options.Verify || options.TryWarmReuse == nil {
		return nil, false, nil
	}
	if _, err := os.Stat(filepath.Join(options.Cache, "digests")); err != nil {
		return nil, false, nil
	}
	origLog := options.Log
	var warmLog bytes.Buffer
	options.Log = &warmLog
	prepared, err := prepareInternal(ctx, options, true)
	if errors.Is(err, errWarmMiss) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if prepared != nil && prepared.ReusedDigest != "" {
		if origLog != nil && warmLog.Len() > 0 {
			_, _ = origLog.Write(warmLog.Bytes())
		}
		return prepared, true, nil
	}
	if prepared != nil {
		_ = prepared.Close()
	}
	return nil, false, nil
}

// Prepare executes the selected Dockerfile target, writes native and bundle
// evidence, unmounts non-final stage roots, and freezes the final rootfs
// read-only. On success the caller owns the returned Prepared handle and must
// call Close once fingerprinting and cataloging have completed.
func Prepare(ctx context.Context, options Options) (_ *Prepared, err error) {
	return prepareInternal(ctx, options, false)
}

// prepareInternal builds with stubs first. If a command needs a program behind one, it
// builds again and compiles in the RUN that wrote the stub. Each attempt has its own
// engine, but the snapshots of the last one remain.
func prepareInternal(ctx context.Context, options Options, warmCheckOnly bool) (*Prepared, error) {
	if options.Platform.OS != "linux" || options.Platform.Architecture != runtime.GOARCH {
		return nil, fmt.Errorf("native builds require linux/%s; requested %s", runtime.GOARCH, options.Platform.String())
	}
	root, err := os.OpenRoot(options.Context)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dockerfile, err := filepath.Rel(options.Context, options.Dockerfile)
	if err != nil {
		return nil, err
	}
	data, err := recipe.ReadDockerfile(root, dockerfile)
	if err != nil {
		return nil, err
	}
	compilers := compilersName(options, data)
	compile := readCompilers(options.Cache, compilers)
	for retried := false; ; retried = true {
		prepared, err := prepareOnce(ctx, options, warmCheckOnly, root, dockerfile, data, compile)
		need, ok := errors.AsType[*compilersNeeded](err)
		if !ok {
			if err == nil && retried && ctx.Err() == nil {
				if err := writeCompilers(ctx, options.Cache, compilers, compile); err != nil {
					return nil, errors.Join(err, prepared.Close())
				}
			}
			return prepared, err
		}
		if options.Log != nil {
			fmt.Fprintf(options.Log, "%s, so the build starts again with the compiler\n", need)
		}
		for _, run := range need.runs {
			compile[run] = true
		}
	}
}

func prepareOnce(ctx context.Context, options Options, warmCheckOnly bool, root *os.Root, dockerfile string, data []byte, compile map[string]bool) (_ *Prepared, err error) {
	// An attempt expands the variables of the parsed instructions in place.
	r, err := recipe.Parse(strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	goProxyCfg := options.GoProxyCache
	if goProxyCfg.CacheRoot == "" {
		goProxyCfg.CacheRoot = options.Cache
	}
	goProxyCfg, err = goProxyCfg.Normalize()
	if err != nil {
		return nil, err
	}
	cratesCfg := options.CratesCache
	if options.Strict || options.NoShims {
		cratesCfg = depcache.CratesConfig{} // Only the Cargo shim can use it.
	}
	cratesCfg.CacheRoot = cmp.Or(cratesCfg.CacheRoot, options.Cache)
	cratesCfg, err = cratesCfg.Normalize()
	if err != nil {
		return nil, err
	}
	e := &engine{
		options:       options,
		recipe:        r,
		warmCheckOnly: warmCheckOnly,
		bases:         make(map[string]cachedBase),
		baseCalls:     make(map[string]*baseCall),
		log:           newSyncWriter(options.Log),
		goProxyCfg:    goProxyCfg,
		cratesCfg:     cratesCfg,
		proxyCtx:      ctx,
		dockerfileSum: sum(data),
		compile:       compile,
	}
	defer func() {
		err = errors.Join(err, e.closeProxies())
	}()
	parseLex := shell.NewLex(r.EscapeToken)
	e.global = map[string]string{"TARGETOS": "linux", "TARGETARCH": runtime.GOARCH, "TARGETPLATFORM": options.Platform.String(), "BUILDPLATFORM": "linux/" + runtime.GOARCH, "BUILDOS": "linux", "BUILDARCH": runtime.GOARCH, "TARGETVARIANT": options.Platform.Variant}
	for _, command := range r.MetaArgs {
		if err := e.applyArgs(parseLex, nil, e.global, &command); err != nil {
			return nil, err
		}
	}
	for i := range r.Stages {
		r.Stages[i].BaseName, err = expandWord(parseLex, r.Stages[i].BaseName, e.global)
		if err != nil {
			return nil, err
		}
		if r.Stages[i].Platform != "" {
			platform, err := expandWord(parseLex, r.Stages[i].Platform, e.global)
			if err != nil {
				return nil, err
			}
			if platform != options.Platform.String() {
				return nil, fmt.Errorf("FROM platform %s differs from native target %s", platform, options.Platform.String())
			}
		}
	}
	if err := r.ExpandTriggers(); err != nil {
		return nil, err
	}
	plan, err := r.PlanGraph(options.Target)
	if err != nil {
		return nil, err
	}
	if options.Bounded {
		if err := checkBounded(r, plan); err != nil {
			return nil, err
		}
	}
	e.states = make([]state, len(r.Stages))
	e.roots = make([]string, len(r.Stages))
	e.rootKeys = make([][]string, len(r.Stages))
	if shim.CurrentArchSupported() {
		if plan, e.omitted, err = omitCopies(r, options.Target, plan, e.compiles); err != nil {
			return nil, err
		}
	}
	e.slice = analyzeSlice(r, plan, options.Strict, options.NoShims)
	order := plan.Order
	if !warmCheckOnly {
		for _, dir := range []string{"snapshots", "locks"} {
			if err := os.MkdirAll(filepath.Join(options.Cache, dir), 0755); err != nil {
				return nil, err
			}
		}
		if err := os.MkdirAll(filepath.Join(options.Cache, "work"), 0700); err != nil {
			return nil, err
		}
		if err := checkLayers(ctx, options); err != nil {
			return nil, &errcode.Error{Code: errcode.WorkerUnavailable, Err: err}
		}
		e.workspace, err = os.MkdirTemp(filepath.Join(options.Cache, "work"), "build-")
		if err != nil {
			return nil, err
		}
	}
	var closeContext func() error
	transferred := false
	defer func() {
		if transferred {
			return
		}
		e.mountMu.Lock()
		mounts := slices.Clone(e.mountedRoots)
		e.mountedRoots = nil
		e.mountMu.Unlock()
		for _, mount := range slices.Backward(mounts) {
			err = errors.Join(err, unmount(mount))
		}
		if e.workspace != "" {
			err = errors.Join(err, os.RemoveAll(e.workspace))
		}
		if closeContext != nil {
			err = errors.Join(err, closeContext())
		}
	}()
	matcher, patterns, err := e.ignore(root, dockerfile)
	if err != nil {
		return nil, err
	}
	var ownedContext bool
	e.context, ownedContext, err = options.Batch.contextFor(options.Context, matcher, patterns)
	if err != nil {
		return nil, err
	}
	if ownedContext {
		closeContext = e.context.Close
	}
	e.result = Result{DockerfileSHA256: sum(data), Bases: make(map[string]string), PhaseSeconds: make(map[string]float64), IDMap: options.IDMap, RunNetwork: options.RunNetwork, Layers: options.Layers, Bounded: options.Bounded}
	recordPhase := func(phase string, elapsed float64) {
		e.phaseMu.Lock()
		e.result.PhaseSeconds[phase] += elapsed
		e.phaseMu.Unlock()
		fmt.Fprintf(e.log, "  timing %s %.6f\n", phase, elapsed)
	}
	tasks, taskOrder, deps := scheduleStages(r, plan)
	finalIndex := order[len(order)-1]
	anyMissed := false
	runStage := func(stageCtx context.Context, taskID int) (stageOutput, error) {
		if err := stageCtx.Err(); err != nil {
			return stageOutput{}, err
		}
		lex := shell.NewLex(r.EscapeToken)
		task := tasks[taskID]
		index := task.stage
		stage := r.Stages[index]
		name := stageName(stage, index)
		s := e.states[index]
		missed := false
		if !task.resume {
			fmt.Fprintf(e.log, "stage %s\n", name)
			started := time.Now()
			var err error
			s, missed, err = e.base(stageCtx, index)
			if err != nil {
				if errors.Is(err, errWarmMiss) {
					return stageOutput{}, errWarmMiss
				}
				return stageOutput{}, fmt.Errorf("FROM %s: %w", stage.BaseName, err)
			}
			recordPhase("FROM", time.Since(started).Seconds())
		}
		var remapped int64
		copiedFromSrcs := make(map[int][]string)
		for cmdIdx := task.start; cmdIdx < task.end; cmdIdx++ {
			command := stage.Commands[cmdIdx]
			if err := stageCtx.Err(); err != nil {
				return stageOutput{}, err
			}
			if e.slice != nil && e.slice.skipCmd[index][cmdIdx] {
				continue
			}
			trailingCopy := e.slice != nil && e.slice.trailingCopy[index][cmdIdx]
			runID := shim.RunID(index, cmdIdx)
			var cargoUses []string
			if e.slice != nil {
				cargoUses = e.slice.cargoUses[index][cmdIdx]
			}
			allowHardlinkCopy := true
			if cc, ok := command.(*instructions.CopyCommand); ok && cc.From != "" {
				if fromIdx, ok := e.recipe.StageIndex(cc.From); ok {
					prev := copiedFromSrcs[fromIdx]
					for _, sp := range cc.SourcePaths {
						cleanSP := path.Clean("/" + sp)
						for _, old := range prev {
							if pathsOverlap(cleanSP, old) {
								allowHardlinkCopy = false
								break
							}
						}
						if !allowHardlinkCopy {
							break
						}
					}
					for _, sp := range cc.SourcePaths {
						copiedFromSrcs[fromIdx] = append(copiedFromSrcs[fromIdx], path.Clean("/"+sp))
					}
				}
			}
			started := time.Now()
			next, stepMissed, err := e.stepWithSlice(stageCtx, lex, s, command, trailingCopy, runID, cargoUses, allowHardlinkCopy)
			if err != nil {
				if errors.Is(err, errWarmMiss) {
					return stageOutput{}, errWarmMiss
				}
				where := fmt.Sprintf("stage %s line %d %s", name, command.Location()[0].Start.Line, command.Name())
				if runs := e.compilersFor(runID, s, command, err); len(runs) > 0 && stageCtx.Err() == nil {
					return stageOutput{}, &compilersNeeded{runs: runs, step: where}
				}
				return stageOutput{}, fmt.Errorf("%s: %w", where, err)
			}
			next.Stubs = append(e.stubsBefore(s, command), e.noteStubs(runID, next)...)
			s = next
			missed = missed || stepMissed
			remapped += s.Remapped
			recordPhase(strings.ToUpper(command.Name()), time.Since(started).Seconds())
		}
		return stageOutput{state: s, missed: missed, remapped: remapped}, nil
	}
	var remappedByAdd int64
	err = runStageDAG(
		ctx,
		taskOrder,
		deps,
		options.StageConcurrency,
		runStage,
		func(taskID int, out stageOutput) {
			e.states[tasks[taskID].stage] = out.state
			anyMissed = anyMissed || out.missed
			remappedByAdd += out.remapped
		},
		nil,
	)
	if proxyErr := e.closeProxies(); proxyErr != nil {
		err = errors.Join(err, proxyErr)
	}
	if err != nil {
		return nil, err
	}
	e.result.Stages = make([]string, 0, len(order))
	for _, index := range order {
		e.result.Stages = append(e.result.Stages, stageName(r.Stages[index], index))
	}
	if options.IDMap == kernel.MapSingle {
		e.result.RemappedOwners = make(map[string]int64, len(e.result.Bases))
		for reference := range e.result.Bases {
			e.result.RemappedOwners[reference] = e.bases[baseRefKey(reference)].state.Remapped
		}
		if remappedByAdd > 0 {
			e.result.RemappedOwners["ADD"] = remappedByAdd
		}
	}
	final := e.states[finalIndex]
	e.result.SnapshotSHA256 = final.Key

	stageLayers := make([][]string, 0, max(0, len(order)-1))
	for _, index := range order[:len(order)-1] {
		stageLayers = append(stageLayers, e.states[index].Layers)
	}
	stackKey := computeStackKey(options.Cache, options.EngineSHA256, final.Layers, stageLayers)
	if !options.Verify && !anyMissed && stackKey != "" && options.TryWarmReuse != nil {
		reusedDigest, ok, err := options.TryWarmReuse(ctx, stackKey, recordPhase)
		if err != nil {
			return nil, err
		}
		if ok && reusedDigest != "" {
			return &Prepared{
				Result:       e.result,
				StackKey:     stackKey,
				ReusedDigest: reusedDigest,
				log:          e.log,
				phaseMu:      &e.phaseMu,
			}, nil
		}
	}
	if warmCheckOnly {
		return nil, errWarmMiss
	}

	// Only mount non-final stages that actually contain var/lib/dpkg/status.
	stages := make([]provenance.Stage, 0, max(0, len(order)-1))
	for _, index := range order[:len(order)-1] {
		if !provenance.LayersHaveDpkgStatus(e.states[index].Layers) {
			continue
		}
		root, err := e.stageRoot(index)
		if err != nil {
			return nil, err
		}
		stages = append(stages, provenance.Stage{
			Root:   root,
			Layers: e.states[index].Layers,
		})
	}

	var finalRoot string
	var extraDocs [][]byte
	if options.NativeCatalog {
		// Collect provenance before unmounting the other stages. Bundled JS
		// evidence only needs the final root and can run alongside hashing.
		finalRoot, err = e.mount(ctx, final, "")
		if err != nil {
			return nil, err
		}
		e.mountMu.Lock()
		stageMounts := slices.Clone(e.mountedRoots)
		e.mountedRoots = append(e.mountedRoots, finalRoot)
		e.mountMu.Unlock()

		started := time.Now()
		provDoc, err := provenance.CollectDocument(ctx, finalRoot, provenance.Options{
			Stages:              stages,
			ValidateFinalDistro: true,
		})
		if err != nil {
			return nil, fmt.Errorf("record copied native packages: %w", err)
		}
		if len(provDoc) > 0 {
			extraDocs = append(extraDocs, provDoc)
		}
		recordPhase("provenance", time.Since(started).Seconds())

		var unmountErr error
		for _, mount := range slices.Backward(stageMounts) {
			if err := unmount(mount); err != nil {
				unmountErr = errors.Join(unmountErr, err)
			}
		}
		e.mountMu.Lock()
		e.mountedRoots = []string{finalRoot}
		e.mountMu.Unlock()
		if unmountErr != nil {
			return nil, unmountErr
		}
	} else {
		upper := filepath.Join(e.workspace, "evidence")
		if err := os.Mkdir(upper, 0755); err != nil {
			return nil, err
		}
		finalRoot, err = e.mount(ctx, final, upper)
		if err != nil {
			return nil, err
		}
		e.mountMu.Lock()
		stageMounts := slices.Clone(e.mountedRoots)
		e.mountedRoots = append(e.mountedRoots, finalRoot)
		e.mountMu.Unlock()
		started := time.Now()
		if err := provenance.RecordWithOptions(ctx, finalRoot, provenance.Options{
			Stages:              stages,
			ValidateFinalDistro: true,
		}); err != nil {
			return nil, fmt.Errorf("record copied native packages: %w", err)
		}
		recordPhase("provenance", time.Since(started).Seconds())
		// Non-final stage roots are no longer needed once native provenance is recorded.
		var unmountErr error
		for _, mount := range slices.Backward(stageMounts) {
			if err := unmount(mount); err != nil {
				unmountErr = errors.Join(unmountErr, err)
			}
		}
		e.mountMu.Lock()
		e.mountedRoots = []string{finalRoot}
		e.mountMu.Unlock()
		if unmountErr != nil {
			return nil, unmountErr
		}
		started = time.Now()
		if err := bundle.Record(ctx, finalRoot); err != nil {
			return nil, fmt.Errorf("record bundled JavaScript packages: %w", err)
		}
		recordPhase("bundle", time.Since(started).Seconds())
		if err := freeze(options.Layers, finalRoot); err != nil {
			return nil, fmt.Errorf("freeze production filesystem: %w", err)
		}
	}
	// Context directory handle is no longer needed once build stages complete.
	if closeContext != nil {
		if err := closeContext(); err != nil {
			return nil, err
		}
		closeContext = nil
	}
	transferred = true
	return &Prepared{
		Root:           finalRoot,
		Layers:         slices.Clone(final.Layers),
		LayerKeys:      layerCatalogKeys(options.Cache, final.Layers),
		ExtraDocuments: extraDocs,
		Result:         e.result,
		SnapshotMissed: anyMissed,
		StackKey:       stackKey,
		workspace:      e.workspace,
		log:            e.log,
		phaseMu:        &e.phaseMu,
	}, nil
}

func stageName(stage instructions.Stage, index int) string {
	if stage.Name != "" {
		return stage.Name
	}
	return strconv.Itoa(index)
}

func (e *engine) ignore(root *os.Root, dockerfile string) (*patternmatcher.PatternMatcher, []string, error) {
	file, err := recipe.OpenContextFile(root, dockerfile+".dockerignore")
	if errors.Is(err, os.ErrNotExist) {
		file, err = recipe.OpenContextFile(root, ".dockerignore")
	}
	var matcher *patternmatcher.PatternMatcher
	if errors.Is(err, os.ErrNotExist) {
		matcher, err = patternmatcher.New(nil)
	} else if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", dockerfile, err)
	} else {
		defer file.Close()
		matcher, err = recipe.ReadIgnore(file)
	}
	if err != nil {
		return nil, nil, err
	}
	patterns := make([]string, 0, len(matcher.Patterns())+2)
	for _, p := range matcher.Patterns() {
		value := p.String()
		if p.Exclusion() {
			value = "!" + value
		}
		patterns = append(patterns, value)
	}
	// A caller may keep tool output or its cache below the context directory.
	// Never snapshot the build's own staging directory or persistent storage.
	for _, directory := range []string{e.options.Cache, e.options.Artifacts} {
		rel, err := filepath.Rel(e.options.Context, directory)
		if err != nil {
			return nil, nil, err
		}
		if filepath.IsLocal(rel) && rel != "." {
			patterns = append(patterns, filepath.ToSlash(rel))
		}
	}
	finalMatcher, err := patternmatcher.New(patterns)
	if err != nil {
		return nil, nil, err
	}
	return finalMatcher, patterns, nil
}

func (e *engine) base(ctx context.Context, index int) (state, bool, error) {
	reference := e.recipe.Stages[index].BaseName
	if parent, ok := e.recipe.BaseStage(index); ok {
		original := e.states[parent]
		if original.Key == "" {
			return state{}, false, fmt.Errorf("parent stage %s is not built", reference)
		}
		return clone(original), false, nil
	}
	cacheKey := baseRefKey(reference)
	e.baseMu.Lock()
	if existing, ok := e.bases[cacheKey]; ok {
		e.result.Bases[reference] = existing.digest
		e.baseMu.Unlock()
		return clone(existing.state), false, nil
	}
	if call, ok := e.baseCalls[cacheKey]; ok {
		e.baseMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return state{}, false, call.err
			}
			e.baseMu.Lock()
			e.result.Bases[reference] = call.digest
			e.baseMu.Unlock()
			return clone(call.state), call.missed, nil
		case <-ctx.Done():
			return state{}, false, ctx.Err()
		}
	}
	call := &baseCall{done: make(chan struct{})}
	e.baseCalls[cacheKey] = call
	e.baseMu.Unlock()

	s, missed, err := func() (s state, missed bool, err error) {
		var digest string
		finished := false
		defer func() {
			e.baseMu.Lock()
			if !finished {
				call.err = errBaseResolvePanicked
			} else {
				if err == nil {
					e.result.Bases[reference] = digest
					e.bases[cacheKey] = cachedBase{state: clone(s), digest: digest}
					call.state = clone(s)
					call.digest = digest
					call.missed = missed
				}
				call.err = err
			}
			// Stages racing precheck cancellation should share the miss too.
			if !errors.Is(call.err, errWarmMiss) {
				delete(e.baseCalls, cacheKey)
			}
			close(call.done)
			e.baseMu.Unlock()
		}()
		s, digest, missed, err = e.resolveExternalBase(ctx, reference)
		finished = true
		return s, missed, err
	}()

	if err != nil {
		return state{}, false, err
	}
	return s, missed, nil
}

func (e *engine) resolveExternalBase(ctx context.Context, reference string) (state, string, bool, error) {
	return e.options.Batch.resolveBase(ctx, e.options.Cache, reference, e.options.Platform, func() (state, string, bool, error) {
		return e.resolveExternalBaseUncached(ctx, reference)
	})
}

func (e *engine) resolveExternalBaseUncached(ctx context.Context, reference string) (state, string, bool, error) {
	s := state{Args: make(map[string]string)}
	var digest string
	var img v1.Image
	commit := func(context.Context) (v1.Image, error) { return img, nil }
	if reference == "scratch" {
		digest = "scratch"
		s.Config.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	} else {
		var err error
		store := oci.Store{Root: filepath.Join(e.options.Cache, "oci")}
		if e.warmCheckOnly {
			var ok bool
			img, ok, err = store.ResolveWarmBase(ctx, reference, e.options.Platform)
			if err != nil {
				return s, "", false, err
			}
			if !ok {
				return s, "", false, errWarmMiss
			}
		} else {
			pinned := e.options.PrecheckedBases.resolve(reference, e.options.Platform)
			img, commit, err = store.OpenBase(ctx, pinned, e.options.Platform)
			if err != nil {
				return s, "", false, err
			}
		}
		hash, err := img.Digest()
		if err != nil {
			return s, "", false, err
		}
		digest = hash.String()
		if e.warmCheckOnly {
			e.options.PrecheckedBases.record(reference, e.options.Platform, hash)
		}
		config, err := img.ConfigFile()
		if err != nil {
			return s, "", false, err
		}
		if len(config.Config.OnBuild) > 0 {
			return s, "", false, fmt.Errorf("base image ONBUILD is unsupported")
		}
		s.Config = *config.Config.DeepCopy()
	}
	s.Key = sum([]byte(baseKeyVersion + "\n" + digest + "\n" + e.options.Platform.String() + idMapKey(e.options.IDMap) + boundedKey(e.options.Bounded)))
	directory := filepath.Join(e.options.Cache, "bases", s.Key)
	missed := false
	if e.warmCheckOnly {
		if _, err := os.Stat(filepath.Join(directory, "ready")); err != nil {
			return s, "", false, errWarmMiss
		}
	} else if !e.options.Batch.hasUnpackedBase(e.options.Cache, s.Key) {
		unlock, err := cachefs.Lock(ctx, filepath.Join(e.options.Cache, "locks", "base-"+s.Key))
		if err != nil {
			return s, "", false, err
		}
		defer unlock()
		if _, err := os.Stat(filepath.Join(directory, "ready")); errors.Is(err, os.ErrNotExist) {
			missed = true
			if err := os.MkdirAll(filepath.Dir(directory), 0755); err != nil {
				return s, "", false, err
			}
			tmp, err := os.MkdirTemp(filepath.Dir(directory), "base-")
			if err != nil {
				return s, "", false, err
			}
			defer os.RemoveAll(tmp)
			if err := os.Mkdir(filepath.Join(tmp, "root"), 0755); err != nil {
				return s, "", false, err
			}
			var ready []byte
			if e.options.IDMap == kernel.MapSingle {
				var remapped int64
				if img != nil {
					if remapped, err = rootfs.UnpackAsRoot(ctx, filepath.Join(tmp, "root"), img); err != nil {
						return s, "", false, err
					}
				}
				ready = strconv.AppendInt(nil, remapped, 10)
			} else if img != nil {
				if err := rootfs.Unpack(ctx, filepath.Join(tmp, "root"), img); err != nil {
					return s, "", false, err
				}
			}
			if err := os.WriteFile(filepath.Join(tmp, "ready"), ready, 0644); err != nil {
				return s, "", false, err
			}
			if err := os.Rename(tmp, directory); err != nil {
				return s, "", false, err
			}
		} else if err != nil {
			return s, "", false, err
		}
		e.options.Batch.markUnpackedBase(e.options.Cache, s.Key)
	}
	if _, err := commit(ctx); err != nil {
		return s, "", false, err
	}
	if e.options.IDMap == kernel.MapSingle {
		data, err := os.ReadFile(filepath.Join(directory, "ready"))
		if err != nil {
			return s, "", false, err
		}
		if s.Remapped, err = strconv.ParseInt(string(data), 10, 64); err != nil {
			return s, "", false, fmt.Errorf("read remapped owners: %w", err)
		}
	}
	s.Layers = []string{filepath.Join(directory, "root")}
	if s.Config.WorkingDir == "" {
		s.Config.WorkingDir = "/"
	}
	if !hasEnv(s.Config.Env, "PATH") {
		s.Config.Env = append(s.Config.Env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return s, digest, missed, nil
}

// arguments returns the process a command line starts, through the stage's shell
// unless the line is in JSON form.
func (s state) arguments(line instructions.ShellDependantCmdLine) []string {
	if !line.PrependShell {
		return slices.Clone(line.CmdLine)
	}
	shell := slices.Clone(s.Config.Shell)
	if len(shell) == 0 {
		shell = []string{"/bin/sh", "-c"}
	}
	return append(shell, strings.Join(line.CmdLine, " "))
}

func clone(s state) state {
	s.Layers = slices.Clone(s.Layers)
	s.Stubs = slices.Clone(s.Stubs)
	s.Config = *s.Config.DeepCopy()
	s.Args = cloneMap(s.Args)
	return s
}

func cloneMap(m map[string]string) map[string]string {
	result := make(map[string]string, len(m))
	for key, value := range m {
		result[key] = value
	}
	return result
}

// environment merges ENV and ARG. An argument is only in args if it was declared
// after an ENV of the same name, since the later of the two counts.
func environment(env []string, args map[string]string) map[string]string {
	result := make(map[string]string, len(env)+len(args))
	for _, item := range env {
		key, value, _ := strings.Cut(item, "=")
		result[key] = value
	}
	maps.Copy(result, args)
	return result
}

func expandWord(lex *shell.Lex, value string, env map[string]string) (string, error) {
	result, _, err := lex.ProcessWord(value, mapEnv(env))
	return result, err
}

type mapEnv map[string]string

func (m mapEnv) Get(key string) (string, bool) { value, ok := m[key]; return value, ok }
func (m mapEnv) Keys() []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}

func (e *engine) applyArgs(lex *shell.Lex, env []string, args map[string]string, command *instructions.ArgCommand) error {
	for _, arg := range command.Args {
		if value, ok := e.options.Args[arg.Key]; ok {
			args[arg.Key] = value
		} else if arg.Value != nil {
			value, err := expandWord(lex, *arg.Value, environment(env, args))
			if err != nil {
				return err
			}
			args[arg.Key] = value
		} else if value, ok := e.global[arg.Key]; ok {
			args[arg.Key] = value
		}
	}
	return nil
}

func pathsOverlap(a, b string) bool {
	if a == b || a == "/" || b == "/" {
		return true
	}
	return strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (e *engine) stepWithSlice(ctx context.Context, lex *shell.Lex, s state, command instructions.Command, trailingCopy bool, runID string, cargoUses []string, allowHardlinkCopy bool) (_ state, missed bool, err error) {
	s = clone(s)
	s.Remapped, s.StubID, s.SawStubs, s.readUses = 0, "", false, false
	expand := func(value string) (string, error) { return expandWord(lex, value, environment(s.Config.Env, s.Args)) }
	if expandable, ok := command.(instructions.SupportsSingleWordExpansion); ok {
		if _, isArg := command.(*instructions.ArgCommand); !isArg {
			if err := expandable.Expand(expand); err != nil {
				return s, false, err
			}
		}
	}
	if expandable, ok := command.(instructions.SupportsSingleWordExpansionRaw); ok {
		// Heredoc contents keep their quotes.
		raw := shell.NewLex('\\')
		raw.SkipProcessQuotes = true
		if err := expandable.ExpandRaw(func(value string) (string, error) { return expandWord(raw, value, environment(s.Config.Env, s.Args)) }); err != nil {
			return s, false, err
		}
	}
	keyData := s.Key + "\n" + fmt.Sprint(command)
	if e.recipe.EscapeToken != parser.DefaultEscapeToken {
		keyData += "\nescape:" + string(e.recipe.EscapeToken)
	}
	if s.CommitID != "" {
		keyData += "\nparent-commit:" + s.CommitID
	}
	if s.Config.User != "" && !strings.Contains(s.Config.User, ":") {
		keyData += "\n" + userPrimaryGroupMarker
	}
	for key := range s.Args {
		if hasEnv(s.Config.Env, key) {
			keyData += "\n" + argOverEnvMarker
			break
		}
	}
	var mutate func(string) error
	var directUpper func(string) error
	var from *stageCopy
	var copyInputs string // The key data of a COPY --from without its stage.
	var shims bool
	var remapped atomic.Int64
	switch c := command.(type) {
	case *instructions.ArgCommand:
		if err := e.applyArgs(lex, s.Config.Env, s.Args, c); err != nil {
			return s, false, err
		}
	case *instructions.EnvCommand:
		for _, pair := range c.Env {
			s.Config.Env = setEnv(s.Config.Env, pair.Key, pair.Value, c.Unset)
			delete(s.Args, pair.Key)
		}
	case *instructions.LabelCommand:
		if s.Config.Labels == nil {
			s.Config.Labels = make(map[string]string)
		}
		for _, pair := range c.Labels {
			if c.Unset {
				delete(s.Config.Labels, pair.Key)
			} else {
				s.Config.Labels[pair.Key] = pair.Value
			}
		}
		// Runtime image labels do not alter the filesystem or downstream steps.
		return s, false, nil
	case *instructions.WorkdirCommand:
		s.Config.WorkingDir = imagePath(s.Config.WorkingDir, c.Path)
		if !rootfs.DirExistsInLayers(s.Layers, s.Config.WorkingDir) {
			mutate = func(root string) error {
				fs, err := rootfs.Open(root)
				if err != nil {
					return err
				}
				defer fs.Close()
				rel, err := fs.Resolve(s.Config.WorkingDir, true)
				if err != nil {
					return err
				}
				if info, err := fs.Root.Stat(rel); err == nil {
					if !info.IsDir() {
						return fmt.Errorf("WORKDIR is not a directory")
					}
					return nil
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
				var created []string
				for parent := rel; parent != "."; parent = path.Dir(parent) {
					if _, err := fs.Root.Stat(parent); errors.Is(err, os.ErrNotExist) {
						created = append(created, parent)
					} else if err != nil {
						return err
					} else {
						break
					}
				}
				if err := fs.MkdirAll(s.Config.WorkingDir, 0755); err != nil {
					return err
				}
				uid, gid, err := e.userIDs(root, s.Config.User)
				if err != nil {
					return err
				}
				for _, directory := range created {
					if err := fs.Root.Chown(directory, uid, gid); err != nil {
						return err
					}
				}
				return nil
			}
		}
	case *instructions.UserCommand:
		if err := recipe.ValidateUser(c.User); err != nil {
			return s, false, err
		}
		if e.options.IDMap == kernel.MapSingle {
			// Only the worker can mount the image to look up the user.
			if e.warmCheckOnly {
				return s, false, errWarmMiss
			}
			root, err := e.mount(ctx, s, "")
			if err != nil {
				return s, false, err
			}
			_, _, err = e.userIDs(root, c.User)
			if err := errors.Join(err, unmount(root)); err != nil {
				return s, false, err
			}
		}
		s.Config.User = c.User
	case *instructions.HealthCheckCommand, *instructions.MaintainerCommand, *instructions.OnbuildCommand:
		// Image metadata does not change the filesystem being cataloged.
		return s, false, nil
	case *instructions.VolumeCommand:
		// BuildKit records runtime mounts without creating or hiding build files.
		if s.Config.Volumes == nil {
			s.Config.Volumes = make(map[string]struct{})
		}
		for _, volume := range c.Volumes {
			if volume == "" {
				return s, false, errors.New("VOLUME path cannot be empty")
			}
			s.Config.Volumes[volume] = struct{}{}
		}
		return s, false, nil
	case *instructions.StopSignalCommand:
		if err := recipe.ValidateStopSignal(c.Signal); err != nil {
			return s, false, err
		}
		s.Config.StopSignal = c.Signal
	case *instructions.CmdCommand:
		s.Config.Cmd = s.arguments(c.ShellDependantCmdLine)
		return s, false, nil
	case *instructions.EntrypointCommand:
		s.Config.Entrypoint = s.arguments(c.ShellDependantCmdLine)
		s.Config.Cmd = nil
		return s, false, nil
	case *instructions.ShellCommand:
		s.Config.Shell = slices.Clone(c.Shell)
	case *instructions.ExposeCommand:
		if s.Config.ExposedPorts == nil {
			s.Config.ExposedPorts = make(map[string]struct{})
		}
		for _, port := range c.Ports {
			port, err := expand(port)
			if err != nil {
				return s, false, err
			}
			if !strings.Contains(port, "/") {
				port += "/tcp"
			}
			s.Config.ExposedPorts[port] = struct{}{}
		}
		return s, false, nil
	case *instructions.CopyCommand, *instructions.AddCommand:
		if e.omitted[runID] {
			keyData += "\n" + emptyDirMarker
			s.StubID = e.stubID(runID)
			c := command.(*instructions.CopyCommand)
			dest := imagePath(s.Config.WorkingDir, c.DestPath)
			mutate = func(root string) error { return s.createEmptyDir(root, dest, c.Link) }
			break
		}
		var key string
		var err error
		key, from, mutate, directUpper, err = e.copyFiles(ctx, s, command, trailingCopy, allowHardlinkCopy, &remapped)
		if err != nil {
			return s, false, err
		}
		if from != nil {
			copyInputs = keyData + from.inputs
		}
		keyData += key
	case *instructions.RunCommand:
		keyData += "\n" + runMarker + networkKey(e.options.RunNetwork)
		if !e.compiles(runID) {
			keyData += "\n" + sbomShimMarker
			shims = true
			// What the recipe uses is only in the key of a result that depends on it.
			if strings.Contains(runText(c), "cargo") {
				keyData += "\n" + shim.CargoStubID
			}
		}
		if err := recipe.ValidateMounts(c); err != nil {
			return s, false, err
		}
		if e.options.Bounded {
			if err := checkBoundedMounts(c); err != nil {
				return s, false, err
			}
		}
		if e.goProxyCfg.Enabled() && !hasEffectiveEnv(s, "GOPROXY") {
			keyData += "\n" + e.goProxyCfg.SnapshotKey()
		}
		if e.cratesCfg.Enabled() {
			keyData += "\n" + e.cratesCfg.SnapshotKey()
		}
		if len(c.Files) > 0 {
			keyData += fmt.Sprintf("\n%#v", c.Files)
		}
		binds := make(map[*instructions.Mount]*rootfs.CopyPlan)
		for _, m := range instructions.GetMounts(c) {
			if m.Type == instructions.MountTypeSecret || m.Type == instructions.MountTypeSSH {
				continue // Never mounted, so neither needs a target.
			}
			if m.CacheID == "" {
				m.CacheID = path.Clean(m.Target)
			}
			if m.Mode != nil || m.UID != nil || m.GID != nil {
				// BuildKit keeps a separate cache for each owner and mode.
				mode, uid, gid := cacheMountOwner(m)
				if err := e.checkMapped("cache mount "+m.Target, uid, gid); err != nil {
					return s, false, err
				}
				m.CacheID += fmt.Sprintf("\x00%o %d:%d", mode, uid, gid)
			}
			if m.Target = imagePath(s.Config.WorkingDir, m.Target); m.Target == "/" {
				return s, false, errors.New("RUN mount target must be below /")
			}
			if m.Type != instructions.MountTypeBind {
				continue
			}
			if m.From == "" {
				plan, err := e.context.Plan(ctx, rootfs.Sources{Paths: []string{rootfs.Literal(m.Source)}})
				if err != nil {
					return s, false, err
				}
				binds[m] = plan
				keyData += "\n" + plan.Digest
			} else {
				index, _ := e.recipe.StageIndex(m.From)
				keyData += "\n" + e.states[index].Key
				if cid := e.states[index].CommitID; cid != "" {
					keyData += "\nmount-commit:" + cid
				}
			}
		}
		mutate = func(root string) error { return e.run(ctx, root, &s, c, binds, runID, cargoUses) }
	default:
		return s, false, fmt.Errorf("unsupported command %s", command.Name())
	}
	// Hash only build-affecting config (excluding runtime-only Labels, ExposedPorts,
	// Cmd, Entrypoint, Healthcheck, StopSignal, Volumes) so runtime metadata edits
	// do not invalidate cached build snapshots.
	metadata, err := json.Marshal(struct {
		Env        []string
		WorkingDir string
		User       string
		Shell      []string
		Args       map[string]string
	}{s.Config.Env, s.Config.WorkingDir, s.Config.User, s.Config.Shell, s.Args})
	if err != nil {
		return s, false, err
	}
	key := func(data string) string {
		return sum([]byte(snapshotKeyVersion + layersKey(e.options.Layers) + "\n" + data + "\n" + string(metadata)))
	}
	s.Key = key(keyData)
	if mutate == nil {
		return s, false, nil
	}
	// Only the RUN tells which of these keys its result gets.
	stubKey, usesKey := s.Key, s.Key
	if shims {
		stubKey = key(keyData + "\n" + stubMarker)
		usesKey = key(keyData + fmt.Sprintf("\n%s:%s:%q", stubMarker, shim.CargoStubID, cargoUses))
	}
	directory := filepath.Join(e.options.Cache, "snapshots", s.Key)
	find := func() (cached state, directory string, err error) {
		for _, key := range slices.Compact([]string{s.Key, stubKey, usesKey}) {
			directory = filepath.Join(e.options.Cache, "snapshots", key)
			if cached, err = e.readSnapshot(key); !errors.Is(err, os.ErrNotExist) {
				break
			}
		}
		return cached, directory, err
	}
	if e.warmCheckOnly {
		cached, _, err := find()
		if err != nil || cached.CommitID == "" {
			return s, false, errWarmMiss
		}
		fmt.Fprintf(e.log, "  cached %s\n", command.Name())
		return cached, false, nil
	}
	// Targets of a batch can use different files of the same stage.
	return e.options.Batch.runStepSingleflight(ctx, e.options.Cache, usesKey, func() (_ state, missed bool, err error) {
		unlock, err := cachefs.Lock(ctx, filepath.Join(e.options.Cache, "locks", s.Key))
		if err != nil {
			return s, false, err
		}
		defer unlock()
		if cached, directory, err := find(); err == nil {
			if cached.CommitID == "" {
				commitID, err := newCommitID()
				if err != nil {
					return s, false, err
				}
				cached.CommitID = commitID
				updated, err := json.Marshal(cached)
				if err != nil {
					return s, false, err
				}
				if err := cachefs.WriteFile(filepath.Join(directory, "state.json"), updated, 0644); err != nil {
					return s, false, err
				}
			}
			fmt.Fprintf(e.log, "  cached %s\n", command.Name())
			return cached, false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return s, false, err
		}
		if err := cmp.Or(s.checkDest(command), e.checkSources(command)); err != nil {
			return s, false, asStepFailure(err)
		}
		tmp, err := os.MkdirTemp(filepath.Join(e.options.Cache, "snapshots"), "pending-")
		if err != nil {
			return s, false, err
		}
		defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
		publish := func(result state) error {
			data, err := json.Marshal(result)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(tmp, "state.json"), data, 0644); err != nil {
				return err
			}
			// Only a reference to a result that is gone can be here. It has no other files.
			for _, stale := range []string{filepath.Join(directory, "state.json"), directory} {
				if err := os.Remove(stale); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			return os.Rename(tmp, directory)
		}
		if from != nil {
			result, ok, err := e.reuseCopy(ctx, key(copyInputs), from)
			if err != nil {
				return s, false, err
			}
			if ok {
				if err := publish(result); err != nil {
					return s, false, err
				}
				fmt.Fprintf(e.log, "  cached %s\n", command.Name())
				return result, false, nil
			}
		}
		upper := filepath.Join(tmp, "upper")
		if err := os.Mkdir(upper, 0755); err != nil {
			return s, false, err
		}
		fmt.Fprintf(e.log, "  %s\n", command.Name())

		doneDirectly := false
		if directUpper != nil {
			directErr := e.writeLayer(ctx, s, upper, directUpper)
			if directErr == nil {
				doneDirectly = true
			} else if errors.Is(directErr, rootfs.ErrFallbackCopy) {
				if rmErr := os.RemoveAll(upper); rmErr != nil {
					return s, false, rmErr
				}
				if mkErr := os.Mkdir(upper, 0755); mkErr != nil {
					return s, false, mkErr
				}
			} else {
				return s, false, asStepFailure(directErr)
			}
		}

		if !doneDirectly {
			root, err := e.mount(ctx, s, upper)
			if err != nil {
				return s, false, err
			}
			mounted := true
			defer func() {
				if mounted {
					err = errors.Join(err, unmount(root))
				}
			}()
			if err := mutate(root); err != nil {
				return s, false, asStepFailure(err)
			}
			if err := unmount(root); err != nil {
				return s, false, err
			}
			mounted = false
		}

		if s.readUses {
			s.Key = usesKey
		} else if s.StubID != "" || s.SawStubs {
			s.Key = stubKey
		}
		directory = filepath.Join(e.options.Cache, "snapshots", s.Key)
		layer := filepath.Join(directory, "upper")
		if e.options.Layers == kernel.LayersCopy {
			s.Layers = []string{layer}
		} else {
			s.Layers = append([]string{layer}, s.Layers...)
		}
		if c, ok := command.(*instructions.RunCommand); ok && len(s.EmptyDirs) > 0 {
			if _, builds := buildsGo(c); builds {
				s.BuildLayers = append(slices.Clone(s.BuildLayers), layer)
			}
		}
		commitID, err := newCommitID()
		if err != nil {
			return s, false, err
		}
		s.CommitID = commitID
		s.Remapped = remapped.Load()
		if err := publish(s); err != nil {
			return s, false, err
		}
		if from != nil {
			err = e.recordCopy(key(copyInputs), from, s)
		}
		return s, true, err
	})
}

// readSnapshot returns the committed state of a snapshot. An entry with the key of
// another snapshot refers to it, because a COPY --from found the same files again.
func (e *engine) readSnapshot(key string) (state, error) {
	read := func(key string) (cached state, err error) {
		data, err := os.ReadFile(filepath.Join(e.options.Cache, "snapshots", key, "state.json"))
		if err == nil {
			err = json.Unmarshal(data, &cached)
		}
		return cached, err
	}
	cached, err := read(key)
	if err != nil || cached.Key == key {
		return cached, err
	}
	result, err := read(cached.Key)
	if err == nil && (result.Key != cached.Key || result.CommitID != cached.CommitID) {
		err = os.ErrNotExist
	}
	return result, err
}

func (e *engine) mount(ctx context.Context, s state, upper string) (string, error) {
	return mountLayers(ctx, e.options.Layers, e.workspace, s.Layers, upper)
}

// writeLayer lets write fill upper without a mount. Copied layers also need the
// files below, which must not affect where write puts its own.
func (e *engine) writeLayer(ctx context.Context, s state, upper string, write func(string) error) error {
	if e.options.Layers != kernel.LayersCopy {
		return write(upper)
	}
	if len(s.Layers) != 1 {
		return fmt.Errorf("--layers copy expects one full filesystem, not %d layers", len(s.Layers))
	}
	changes, err := os.MkdirTemp(filepath.Dir(upper), "changes-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(changes)
	if err := os.Chmod(changes, 0755); err != nil {
		return err
	}
	if err := write(changes); err != nil {
		return err
	}
	if err := rootfs.Merge(ctx, s.Layers[0], upper); err != nil {
		return err
	}
	return rootfs.Merge(ctx, changes, upper)
}

// userIDs resolves an image user and rejects one that single mode does not map.
func (e *engine) userIDs(root, value string) (int, int, error) {
	uid, gid, err := kernel.UserIDs(root, value)
	if err == nil {
		err = e.checkMapped(value, uid, gid)
	}
	return uid, gid, err
}

func (e *engine) checkMapped(owner string, uid, gid int) error {
	if e.options.IDMap != kernel.MapSingle || uid == 0 && gid == 0 {
		return nil
	}
	return &errcode.Error{Code: errcode.UnmappedID, Err: fmt.Errorf("%s is UID %d and GID %d, but --id-map single maps only root", owner, uid, gid)}
}

// idMapKey separates cached files by the IDs that own them on disk. The default
// adds nothing, which keeps the keys of existing caches.
func idMapKey(mode kernel.IDMap) string {
	if mode == kernel.MapDirect || mode == kernel.MapSingle {
		return "\nid-map:" + string(mode)
	}
	return ""
}

// networkKey separates what RUN left behind with and without a network.
func networkKey(network kernel.Network) string {
	if network == kernel.NetworkNone {
		return "\nrun-network:none"
	}
	return ""
}

// boundedKey separates what a bounded build caches. It is in the key of every base, which
// each later snapshot key contains.
func boundedKey(bounded bool) string {
	if bounded {
		return "\nbounded-v1"
	}
	return ""
}

// cacheMount returns the directory of a RUN cache mount.
func (e *engine) cacheMount(m *instructions.Mount) string {
	return filepath.Join(e.options.Cache, "mounts", e.cacheMountID(m))
}

func (e *engine) cacheMountID(m *instructions.Mount) string {
	return sum([]byte(m.CacheID + idMapKey(e.options.IDMap) + networkKey(e.options.RunNetwork) + boundedKey(e.options.Bounded)))
}

// layersKey separates snapshots that hold a full filesystem from ones that hold changes.
func layersKey(layers kernel.Layers) string {
	if layers == kernel.LayersCopy {
		return "\nlayers:copy"
	}
	return ""
}

// mountLayers mounts srcLayers, the newest first. Writes go to upper, or fail
// if it is empty.
func mountLayers(ctx context.Context, layers kernel.Layers, workspace string, srcLayers []string, upper string) (string, error) {
	if layers == kernel.LayersCopy {
		return mountCopy(ctx, workspace, srcLayers, upper)
	}
	return mountOverlay(workspace, srcLayers, upper)
}

// mountCopy fills the empty directory upper with a copy of the layer and mounts it,
// or mounts the layer itself read-only. pivot_root needs a mount in both cases.
func mountCopy(ctx context.Context, workspace string, srcLayers []string, upper string) (string, error) {
	if len(srcLayers) != 1 {
		return "", fmt.Errorf("--layers copy expects one full filesystem, not %d layers", len(srcLayers))
	}
	source, flags := srcLayers[0], uintptr(unix.MS_NOSUID|unix.MS_NODEV)
	if upper == "" {
		flags |= unix.MS_RDONLY
	} else {
		if err := rootfs.Merge(ctx, source, upper); err != nil {
			return "", fmt.Errorf("copy the build filesystem: %w", err)
		}
		source = upper
	}
	root, err := os.MkdirTemp(workspace, "mount-")
	if err != nil {
		return "", err
	}
	if err := unix.Mount(source, root, "", unix.MS_BIND, ""); err != nil {
		return "", fmt.Errorf("bind the build filesystem: %w", err)
	}
	if err := kernel.RestrictMount(root, flags); err != nil {
		return "", errors.Join(fmt.Errorf("restrict the build filesystem: %w", err), unmount(root))
	}
	// Unlike an overlay, a bind mount keeps this flag of the filesystem below.
	var stat unix.Statfs_t
	err = unix.Statfs(root, &stat)
	if err == nil && stat.Flags&unix.MS_NOEXEC != 0 {
		err = fmt.Errorf("the filesystem of %s is mounted noexec, so RUN could not start a program", workspace)
	}
	if err != nil {
		return "", errors.Join(err, unmount(root))
	}
	return root, nil
}

// freeze makes a mount from mountLayers read-only.
func freeze(layers kernel.Layers, root string) error {
	if layers == kernel.LayersCopy {
		return kernel.RestrictMount(root, unix.MS_RDONLY)
	}
	return unix.MountSetattr(unix.AT_FDCWD, root, 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
}

// openOverlay starts an overlay mount. It fails where the worker lacks the mount API.
func openOverlay() (int, error) {
	fd, err := unix.Fsopen("overlay", unix.FSOPEN_CLOEXEC)
	if errors.Is(err, unix.ENOSYS) {
		return -1, fmt.Errorf("open kernel overlayfs: fsopen: %w (this kernel or sandbox lacks the mount API that --layers overlay needs; --layers copy does not use it)", err)
	}
	if err != nil {
		return -1, fmt.Errorf("open kernel overlayfs: %w", err)
	}
	return fd, nil
}

func mountOverlay(workspace string, srcLayers []string, upper string) (string, error) {
	root, err := os.MkdirTemp(workspace, "mount-")
	if err != nil {
		return "", err
	}
	fd, err := openOverlay()
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	layers := slices.Clone(srcLayers)
	if upper == "" && len(layers) < 2 {
		// Linux overlayfs requires at least two lowerdir entries for read-only
		// mounts (no upperdir). Pad with empty workspace directories so 0- or
		// 1-layer stages (e.g. FROM scratch or unmodified bases) mount cleanly.
		for len(layers) < 2 {
			empty, err := os.MkdirTemp(workspace, "empty-")
			if err != nil {
				return "", err
			}
			layers = append(layers, empty)
		}
	}
	// The fsconfig API avoids mount(2)'s one-page option limit for multi-layer
	// COPY snapshots. lowerdir+ takes one literal path at a time on Linux 6.8+.
	for _, layer := range layers {
		if err := unix.FsconfigSetString(fd, "lowerdir+", layer); err != nil {
			return "", fmt.Errorf("configure overlay lower directory: %w", err)
		}
	}
	if err := unix.FsconfigSetFlag(fd, "userxattr"); err != nil {
		return "", err
	}
	attrs := unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOSUID
	if upper != "" {
		// The kernel leaves an unreadable directory here. The workspace is removed
		// with the privileges that takes, unlike the cache.
		work, err := os.MkdirTemp(workspace, "overlay-")
		if err != nil {
			return "", err
		}
		if err := unix.FsconfigSetString(fd, "upperdir", upper); err != nil {
			return "", fmt.Errorf("the filesystem of %s cannot hold overlay changes, for example because it is an overlay itself: %w", upper, err)
		}
		if err := unix.FsconfigSetString(fd, "workdir", work); err != nil {
			return "", err
		}
		// Unmounting would otherwise flush the cache's whole filesystem to disk,
		// including a base image unpacked just before. RUN ignores fsync too.
		// Guests keep the flush, since closing one cuts the power of its disk.
		if os.Getenv("BOMSCAN_FLUSH_CACHE") == "" {
			if err := unix.FsconfigSetFlag(fd, "volatile"); err != nil {
				return "", err
			}
		}
	} else {
		attrs |= unix.MOUNT_ATTR_RDONLY
	}
	if err := unix.FsconfigCreate(fd); err != nil {
		return "", fmt.Errorf("create overlayfs: %w", err)
	}
	mount, err := unix.Fsmount(fd, unix.FSMOUNT_CLOEXEC, attrs)
	if err != nil {
		return "", fmt.Errorf("mount kernel overlayfs: %w", err)
	}
	defer unix.Close(mount)
	if err := unix.MoveMount(mount, "", unix.AT_FDCWD, root, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return "", err
	}
	return root, nil
}

// unmount retries EBUSY briefly to ride out transient O_CLOEXEC fd inheritance
// during concurrent fork/exec of sibling RUN processes in the same worker.
func unmount(target string) error {
	delay := time.Millisecond
	for attempt := 0; attempt < 30; attempt++ {
		err := unix.Unmount(target, 0)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) {
			return err
		}
		time.Sleep(delay)
		if delay < 20*time.Millisecond {
			delay *= 2
		}
	}
	return unix.Unmount(target, 0)
}

// run executes a RUN. It sets s.StubID, s.SawStubs and s.readUses.
func (e *engine) run(ctx context.Context, root string, s *state, command *instructions.RunCommand, binds map[*instructions.Mount]*rootfs.CopyPlan, runID string, cargoUses []string) error {
	if _, _, err := e.userIDs(root, s.Config.User); err != nil {
		return err
	}
	line, script, err := heredocCommand(command)
	if err != nil {
		return err
	}
	spec := kernel.RunSpec{
		Root:       root,
		WorkingDir: s.Config.WorkingDir,
		User:       s.Config.User,
		Env:        slices.Clone(s.Config.Env),
		Args:       s.arguments(line),
		StrictSync: e.options.Strict,
		SingleID:   e.options.IDMap == kernel.MapSingle,
		Network:    e.options.RunNetwork,
		Layers:     e.options.Layers,
		Bounded:    e.options.Bounded,
	}
	for key, value := range s.Args {
		spec.Env = setEnv(spec.Env, key, value, false)
	}
	text := strings.Join(spec.Args, " ")
	if script != nil {
		text += script.Data
	}
	// Only with the locks is it certain which caches have stubs.
	var cacheIDs []string
	for _, m := range instructions.GetMounts(command) {
		if m.Type == instructions.MountTypeCache {
			cacheIDs = append(cacheIDs, e.cacheMountID(m))
		}
	}
	slices.Sort(cacheIDs)
	cacheIDs = slices.Compact(cacheIDs)
	var caches []string
	for _, id := range cacheIDs {
		unlock, err := cachefs.Lock(ctx, filepath.Join(e.options.Cache, "locks", "cache-"+id))
		if err != nil {
			return err
		}
		defer unlock()
		caches = append(caches, filepath.Join(e.options.Cache, "mounts", id))
	}
	if e.compiles(runID) {
		if err := removeStubs(caches); err != nil {
			return err
		}
	}
	s.SawStubs = slices.ContainsFunc(caches, hasStubs)
	exposed := s.SawStubs || len(e.stubsBefore(*s, command)) > 0
	stateDir, err := e.mountShims(root, command, runID, cargoUses, text, exposed, &spec)
	if err != nil {
		if failure, ok := errors.AsType[*stepFailure](err); ok {
			failure.sawStubs = s.SawStubs
		}
		return err
	}
	if len(s.EmptyDirs) > 0 {
		spec.Env = setEnv(spec.Env, shim.EnvEmptyDirs, strings.Join(slices.Sorted(maps.Keys(s.EmptyDirs)), " "), false)
	}
	if !e.compiles(runID) {
		// Skip work that never changes which packages a build installs.
		for _, setting := range []string{
			"NEXT_TELEMETRY_DISABLED=1", "DO_NOT_TRACK=1", "PIP_COMPILE=0", "npm_config_audit=false",
		} {
			if name, _, _ := strings.Cut(setting, "="); !hasEnv(spec.Env, name) {
				spec.Env = append(spec.Env, setting)
			}
		}
	}
	if e.goProxyCfg.Enabled() && !hasEnv(spec.Env, "GOPROXY") {
		proxy, err := e.goProxy()
		if err != nil {
			return err
		}
		spec.Env = append(spec.Env, "GOPROXY="+proxy.EnvValue())
	}
	if script != nil {
		directory, err := os.MkdirTemp(e.workspace, "script-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(directory)
		if err := errors.Join(writeFile(filepath.Join(directory, filepath.Base(script.Name)), script.Data, 0755), os.Chmod(directory, 0755)); err != nil {
			return err
		}
		spec.Mounts = append(spec.Mounts, kernel.Mount{Source: directory, Target: scriptMount, ReadOnly: true})
	}
	for _, m := range instructions.GetMounts(command) {
		mount := kernel.Mount{Target: m.Target, ReadOnly: m.ReadOnly}
		switch m.Type {
		case instructions.MountTypeTmpfs:
			mount.Size = m.SizeLimit
		case instructions.MountTypeCache:
			mount.Source = e.cacheMount(m)
			if err := createCacheMount(mount.Source, m); err != nil {
				return err
			}
		case instructions.MountTypeBind:
			source, err := e.bindSource(ctx, m, binds[m])
			if err != nil {
				return err
			}
			if binds[m] != nil {
				defer os.RemoveAll(filepath.Dir(source))
			}
			mount.Source = source
		default:
			// Secrets and SSH agents are absent. BuildKit then leaves out the file or
			// socket, but still sets the variable.
			if m.Env != nil && *m.Env != "" {
				spec.Env = setEnv(spec.Env, *m.Env, "", false)
			}
			if m.Type == instructions.MountTypeSSH && !hasEnv(spec.Env, "SSH_AUTH_SOCK") {
				spec.Env = append(spec.Env, "SSH_AUTH_SOCK="+cmp.Or(m.Target, "/run/buildkit/ssh_agent.0"))
			}
			continue
		}
		spec.Mounts = append(spec.Mounts, mount)
	}
	fs, err := rootfs.Open(root)
	if err != nil {
		return err
	}
	defer fs.Close()
	if err := checkGoFiles(fs, *s); err != nil {
		return err
	}
	var missing []string
	for _, target := range append([]string{"/proc", "/dev", "/etc/resolv.conf"}, mountTargets(spec.Mounts)...) {
		rel, err := fs.Resolve(target, true)
		if err != nil {
			return err
		}
		for _, dir := range s.EmptyDirs {
			if pathsOverlap("/"+rel, dir) {
				return s.missesFiles(target + " can add files to a Go package")
			}
		}
		for ; rel != "."; rel = path.Dir(rel) {
			if _, err := fs.Root.Lstat(rel); errors.Is(err, os.ErrNotExist) {
				missing = append(missing, rel)
			} else if err != nil {
				return err
			}
		}
	}
	start, err := fileClock(e.workspace)
	if err != nil {
		return err
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	if stateDir != "" {
		go stopOnReport(runCtx, stop, stateDir, exposed)
	}
	err = kernel.Run(runCtx, spec, e.log)
	if stateDir != "" {
		stubbed, readUses, needs, stateErr := shim.ReadState(stateDir)
		if stateErr != nil {
			return errors.Join(err, stateErr)
		}
		s.readUses = readUses
		if stubbed {
			s.StubID = e.stubID(runID)
			e.noteStubs(runID, *s)
		}
		if stubbed || exposed {
			if err := markStubs(caches); err != nil {
				return err
			}
			if len(needs) > 0 && ctx.Err() == nil {
				err = &errcode.Error{Code: errcode.RunFailed, Err: errors.New("a command needs a program that was not compiled")}
			}
			if err != nil && ctx.Err() == nil {
				if err := removeSince(caches, start); err != nil {
					return err
				}
			}
			if err != nil {
				return &stepFailure{err: err, stubbed: stubbed, sawStubs: s.SawStubs, needs: needs}
			}
		}
	}
	if err != nil {
		return err
	}
	slices.SortFunc(missing, func(a, b string) int { return len(b) - len(a) })
	for _, rel := range slices.Compact(missing) {
		if err := fs.Root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTEMPTY) {
			return fmt.Errorf("remove temporary mount point: %w", err)
		}
	}
	// A script can have written Go files itself.
	return checkGoFiles(fs, *s)
}

// cacheMountOwner returns the mode and owner of a new cache.
func cacheMountOwner(m *instructions.Mount) (mode uint32, uid, gid int) {
	mode = 0755
	if m.Mode != nil {
		mode = uint32(*m.Mode)
	}
	if m.UID != nil {
		uid = int(*m.UID)
	}
	if m.GID != nil {
		gid = int(*m.GID)
	}
	return mode, uid, gid
}

func createCacheMount(directory string, m *instructions.Mount) error {
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(directory), 0755); err != nil {
		return err
	}
	// Later builds use the directory as it is, so it must not appear half set up.
	tmp, err := os.MkdirTemp(filepath.Dir(directory), "pending-")
	if err != nil {
		return err
	}
	mode, uid, gid := cacheMountOwner(m)
	if err := errors.Join(os.Chown(tmp, uid, gid), unix.Chmod(tmp, mode)); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return os.Rename(tmp, directory)
}

// bindSource returns the path of a bind mount's files. RUN never sees the build
// context itself, and what it writes to a writable mount is discarded.
func (e *engine) bindSource(ctx context.Context, m *instructions.Mount, plan *rootfs.CopyPlan) (string, error) {
	if plan != nil {
		directory, err := os.MkdirTemp(e.workspace, "bind-")
		if err != nil {
			return "", err
		}
		source := filepath.Join(directory, "source")
		if err := plan.Copy(ctx, directory, "/source", rootfs.CopyOptions{}); err != nil {
			return "", err
		}
		return source, os.Chmod(source, plan.RootMode())
	}
	index, _ := e.recipe.StageIndex(m.From)
	mount := e.stageRoot
	if !m.ReadOnly {
		mount = func(index int) (string, error) { return e.writableStage(ctx, index) }
	}
	root, err := mount(index)
	if err != nil {
		return "", err
	}
	fs, err := rootfs.Open(root)
	if err != nil {
		return "", err
	}
	rel, err := fs.Resolve(m.Source, true)
	return filepath.Join(root, rel), errors.Join(err, fs.Close())
}

func (e *engine) writableStage(ctx context.Context, index int) (string, error) {
	directory, err := os.MkdirTemp(e.workspace, "bind-")
	if err != nil {
		return "", err
	}
	upper := filepath.Join(directory, "upper")
	if err := os.Mkdir(upper, 0755); err != nil {
		return "", err
	}
	root, err := e.mount(ctx, e.states[index], upper)
	if err != nil {
		return "", err
	}
	e.mountMu.Lock()
	defer e.mountMu.Unlock()
	e.mountedRoots = append(e.mountedRoots, root)
	return root, nil
}

func toolchainPath(env []string) string {
	for _, item := range env {
		if rest, ok := strings.CutPrefix(item, "PATH="); ok && rest != "" {
			return rest
		}
	}
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

// detectImageTools returns those of names that are executables on the PATH of the image.
func detectImageTools(root string, env []string, names ...string) (found []string) {
	fs, err := rootfs.Open(root)
	if err != nil {
		return nil
	}
	defer fs.Close()
	dirs := strings.Split(toolchainPath(env), ":")
	for _, name := range names {
		if slices.ContainsFunc(dirs, func(dir string) bool {
			if dir == "" || dir == shim.MountDir {
				return false
			}
			rel, err := fs.Resolve(path.Join(dir, name), true)
			if err != nil {
				return false
			}
			info, err := fs.Root.Stat(rel)
			return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
		}) {
			found = append(found, name)
		}
	}
	return found
}

func mountTargets(mounts []kernel.Mount) []string {
	result := make([]string, 0, len(mounts))
	for _, m := range mounts {
		result = append(result, m.Target)
	}
	return result
}
func imagePath(work, value string) string {
	if path.IsAbs(value) {
		return path.Clean(value)
	}
	return path.Join("/", work, value)
}
func hasEffectiveEnv(s state, key string) bool {
	if hasEnv(s.Config.Env, key) {
		return true
	}
	_, ok := s.Args[key]
	return ok
}

func hasEnv(env []string, key string) bool {
	for _, item := range env {
		k, _, _ := strings.Cut(item, "=")
		if k == key {
			return true
		}
	}
	return false
}
func setEnv(env []string, key, value string, unset bool) []string {
	result := make([]string, 0, len(env))
	for _, item := range env {
		k, _, _ := strings.Cut(item, "=")
		if k != key {
			result = append(result, item)
		}
	}
	if !unset {
		result = append(result, key+"="+value)
	}
	return result
}

func prependPathEnv(env []string, dir string) []string {
	for i, item := range env {
		if rest, ok := strings.CutPrefix(item, "PATH="); ok {
			if rest == "" {
				env[i] = "PATH=" + dir
			} else {
				env[i] = "PATH=" + dir + ":" + rest
			}
			return env
		}
	}
	return append(env, "PATH="+dir+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
}
func sum(data []byte) string { hash := sha256.Sum256(data); return hex.EncodeToString(hash[:]) }
