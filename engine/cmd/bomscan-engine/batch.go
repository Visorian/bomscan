package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Visorian/bomscan/engine/internal/build"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/depcache"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sync/errgroup"
)

const batchManifestSchema = "bomscan.batch/v1"

var defaultBatchTargetConcurrency = min(max(runtime.GOMAXPROCS(0)/2, 2), 4)

type batchManifest struct {
	SchemaVersion           string        `json:"schemaVersion"`
	PrivateContexts         []string      `json:"privateContexts,omitempty"`
	DepCacheGoProxyScope    string        `json:"depCacheGoproxyScope,omitempty"`
	DepCacheGoProxyUpstream string        `json:"depCacheGoproxyUpstream,omitempty"`
	TargetConcurrency       int           `json:"targetConcurrency,omitempty"`
	Targets                 []batchTarget `json:"targets"`
}

type batchTarget struct {
	ID               string            `json:"id"`
	Context          string            `json:"context"`
	Dockerfile       string            `json:"dockerfile"`
	Target           string            `json:"target,omitempty"`
	Platform         string            `json:"platform,omitempty"`
	BuildArgs        map[string]string `json:"buildArgs,omitempty"`
	Output           string            `json:"output"`
	TimeoutMs        int64             `json:"timeoutMs,omitempty"`
	StageConcurrency int               `json:"stageConcurrency,omitempty"`
	Verify           bool              `json:"verify,omitempty"`
}

type resolvedBatchTarget struct {
	ID               string
	Context          string
	Dockerfile       string
	Target           string
	Platform         v1.Platform
	BuildArgs        map[string]string
	Output           string
	Timeout          time.Duration
	StageConcurrency int
	Verify           bool
}

type batchEvent struct {
	Event    string   `json:"event"`
	Index    int      `json:"index"`
	ID       string   `json:"id"`
	Receipt  *receipt `json:"receipt,omitempty"`
	Error    string   `json:"error,omitempty"`
	Code     string   `json:"code,omitempty"`
	TimedOut bool     `json:"timedOut,omitempty"`
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func runBuildBatch(ctx context.Context, args []string, worker *build.BaseSelections, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("build-batch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var manifestPath, cache, defaultPlatform, syft, catalogerMode string
	var defaultDepCacheScope, defaultDepCacheUpstream string
	var defaultVerify, strict, noShims, allowPartial bool
	var isolated isolation
	defaultStageConcurrency := build.DefaultStageConcurrency
	targetConcurrency := defaultBatchTargetConcurrency
	baseCache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	flags.StringVar(&manifestPath, "manifest", "", "JSON batch manifest file")
	flags.StringVar(&cache, "cache", filepath.Join(baseCache, "bomscan"), "persistent OCI and build cache")
	flags.StringVar(&defaultPlatform, "platform", "linux/"+runtime.GOARCH, "default image platform")
	flags.StringVar(&syft, "syft", "syft", "Syft executable (used for --cataloger=syft or auto fallback)")
	flags.StringVar(&catalogerMode, "cataloger", "auto", "cataloger backend: auto (default: native with fail-closed Syft fallback), native, or syft")
	flags.BoolVar(&allowPartial, "allow-partial", false, allowPartialUsage)
	flags.IntVar(&defaultStageConcurrency, "stage-concurrency", build.DefaultStageConcurrency, "default maximum concurrent independent stages")
	flags.IntVar(&targetConcurrency, "target-concurrency", defaultBatchTargetConcurrency, "maximum concurrent target preparations")
	flags.BoolVar(&defaultVerify, "verify", false, "recompute evidence and filesystem fingerprint before catalog lookup for every target")
	flags.BoolVar(&strict, "strict", false, "disable SBOM-mode slicing, shims, and no-op sync optimization")
	flags.BoolVar(&noShims, "no-shims", false, "disable SBOM-mode compiler shims")
	isolated.register(flags)
	flags.StringVar(&defaultDepCacheScope, "dep-cache-goproxy-scope", "", "default opt-in trust scope for local read-through Go module proxy caching")
	flags.StringVar(&defaultDepCacheUpstream, "dep-cache-goproxy-upstream", "", "default upstream Go module proxy URL when dep-cache scope is set")
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return &usageError{err.Error()}
	}
	mode, err := parseCatalogerMode(catalogerMode, allowPartial)
	if err != nil {
		return err
	}
	if manifestPath == "" || flags.NArg() != 0 {
		return &usageError{"build-batch requires --manifest and accepts no positional arguments"}
	}
	if defaultStageConcurrency < 1 {
		return &usageError{"--stage-concurrency must be at least 1"}
	}
	if targetConcurrency < 1 {
		return &usageError{"--target-concurrency must be at least 1"}
	}
	cache, err = filepath.Abs(cache)
	if err != nil {
		return err
	}
	manifestPath, err = filepath.Abs(manifestPath)
	if err != nil {
		return err
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var manifest batchManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return &usageError{fmt.Sprintf("parse batch manifest: %v", err)}
	}
	if manifest.SchemaVersion != batchManifestSchema {
		return &usageError{fmt.Sprintf("unsupported batch manifest schema %q", manifest.SchemaVersion)}
	}
	if len(manifest.Targets) == 0 {
		return &usageError{"batch manifest requires at least one target"}
	}
	if manifest.TargetConcurrency > 0 && !flagVisited(flags, "target-concurrency") {
		targetConcurrency = manifest.TargetConcurrency
	}
	targets, err := resolveBatchTargets(manifest.Targets, defaultPlatform, defaultStageConcurrency, defaultVerify)
	if err != nil {
		return err
	}
	scope := manifest.DepCacheGoProxyScope
	if scope == "" {
		scope = defaultDepCacheScope
	}
	upstream := manifest.DepCacheGoProxyUpstream
	if upstream == "" {
		upstream = defaultDepCacheUpstream
	}
	goProxyCfg, err := (depcache.GoProxyConfig{
		CacheRoot: cache,
		Scope:     scope,
		Upstream:  upstream,
	}).Normalize()
	if err != nil {
		return &usageError{err.Error()}
	}
	if err := isolated.validate(goProxyCfg); err != nil {
		return err
	}
	if mode == catalogModeSyft {
		syft, err = exec.LookPath(syft)
		if err != nil {
			return fmt.Errorf("find Syft: %w", err)
		}
	} else if looked, lookErr := exec.LookPath(syft); lookErr == nil {
		syft = looked
	} else {
		syft = ""
	}
	if worker == nil {
		bases := new(build.BaseSelections)
		if ok, preErr := tryBatchWarmPrecheck(ctx, bases, targets, manifest.PrivateContexts, goProxyCfg, cache, syft, mode, strict, noShims, isolated, targetConcurrency, stdout, stderr); preErr != nil {
			return preErr
		} else if ok {
			return nil
		}
		return enterWorker(ctx, isolated.idMap, args, bases, stdout, stderr)
	}
	return executeBatch(ctx, worker, targets, manifest.PrivateContexts, goProxyCfg, cache, syft, mode, strict, noShims, isolated, targetConcurrency, stdout, stderr)
}

// tryBatchWarmPrecheck attempts to satisfy an entire warm batch directly on the
// host without entering Linux user namespaces. If any target misses, all
// staging directories are removed and the caller falls back to kernel.Enter.
func tryBatchWarmPrecheck(
	ctx context.Context,
	bases *build.BaseSelections,
	targets []resolvedBatchTarget,
	privateContexts []string,
	goProxyCfg depcache.GoProxyConfig,
	cache, syft string,
	mode catalogMode,
	strict, noShims bool,
	isolated isolation,
	targetConcurrency int,
	stdout, stderr io.Writer,
) (bool, error) {
	for _, t := range targets {
		if t.Verify {
			return false, nil
		}
	}
	engineSHA, err := engineBinarySHA256(ctx, cache)
	if err != nil {
		return false, nil
	}
	batchCache := build.NewBatchCache(privateContexts)
	defer batchCache.Close()

	type warmHit struct {
		staging  string
		prepared *build.Prepared
		coverage coverage.Report
		logs     bytes.Buffer
	}
	hits := make([]*warmHit, len(targets))
	cleanup := func() {
		for _, h := range hits {
			if h != nil {
				if h.prepared != nil {
					_ = h.prepared.Close()
				}
				if h.staging != "" {
					_ = os.RemoveAll(h.staging)
				}
			}
		}
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(min(targetConcurrency, len(targets)))
	for i, target := range targets {
		idx := i
		tgt := target
		g.Go(func() error {
			if err := os.MkdirAll(filepath.Dir(tgt.Output), 0755); err != nil {
				return err
			}
			staging, err := os.MkdirTemp(filepath.Dir(tgt.Output), ".bomscan-")
			if err != nil {
				return err
			}
			sbomPath := filepath.Join(staging, "sbom.cdx.json")
			hit := &warmHit{staging: staging}
			prepared, ok, err := build.TryWarmPrecheck(gctx, build.Options{
				Context:          tgt.Context,
				Dockerfile:       tgt.Dockerfile,
				Target:           tgt.Target,
				Cache:            cache,
				Artifacts:        staging,
				StageConcurrency: tgt.StageConcurrency,
				Platform:         tgt.Platform,
				Args:             tgt.BuildArgs,
				Log:              &hit.logs,
				Batch:            batchCache,
				PrecheckedBases:  bases,
				EngineSHA256:     engineSHA,
				Strict:           strict,
				NoShims:          noShims,
				NativeCatalog:    mode.usesNative(),
				IDMap:            isolated.idMap,
				RunNetwork:       isolated.network,
				Layers:           isolated.layers,
				GoProxyCache:     goProxyCfg,
				TryWarmReuse: func(reuseCtx context.Context, stackKey string, recordPhase func(string, float64)) (digest string, reused bool, err error) {
					digest, hit.coverage, reused, err = tryWarmDigestReuse(reuseCtx, cache, syft, sbomPath, stackKey, mode, &hit.logs, recordPhase)
					return digest, reused, err
				},
			})
			if err != nil || !ok || prepared == nil {
				_ = os.RemoveAll(staging)
				return errors.New("warm precheck miss")
			}
			hit.prepared = prepared
			hits[idx] = hit
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		cleanup()
		return false, nil
	}

	// All targets hit warm cache: publish receipts and emit batch events cleanly.
	defer cleanup()
	for i, target := range targets {
		h := hits[i]
		emitEv := func(ev batchEvent) {
			if data, mErr := json.Marshal(ev); mErr == nil {
				_, _ = stdout.Write(append(data, '\n'))
			}
		}
		emitEv(batchEvent{Event: "start", Index: i, ID: target.ID})
		r, _, err := writeBuildReceipt(h.staging, target.Platform, h.prepared.Result, h.prepared.ReusedDigest, true, h.coverage)
		if err != nil {
			return false, err
		}
		if err := publish(h.staging, target.Output); err != nil {
			return false, err
		}
		h.staging = ""
		if h.logs.Len() > 0 {
			_, _ = stderr.Write(h.logs.Bytes())
		}
		emitEv(batchEvent{Event: "done", Index: i, ID: target.ID, Receipt: &r})
	}
	stats := batchCache.ContextStats()
	if stats.FilesHashed > 0 || stats.SelectionReuses > 0 {
		fmt.Fprintf(stderr, "batch context reuse: filesHashed=%d bytesHashed=%d selectionReuses=%d\n",
			stats.FilesHashed, stats.BytesHashed, stats.SelectionReuses)
	}
	return true, nil
}

func resolveBatchTargets(raw []batchTarget, defaultPlatform string, defaultStageConcurrency int, defaultVerify bool) ([]resolvedBatchTarget, error) {
	resolved := make([]resolvedBatchTarget, 0, len(raw))
	seenOutputs := make(map[string]bool, len(raw))
	for i, item := range raw {
		if item.Context == "" {
			return nil, &usageError{fmt.Sprintf("batch target %d: context is required", i)}
		}
		if item.Output == "" {
			return nil, &usageError{fmt.Sprintf("batch target %d: output is required", i)}
		}
		if item.TimeoutMs < 0 {
			return nil, &usageError{fmt.Sprintf("batch target %d: timeoutMs must be non-negative", i)}
		}
		if item.StageConcurrency < 0 {
			return nil, &usageError{fmt.Sprintf("batch target %d: stageConcurrency must be non-negative", i)}
		}
		platformStr := item.Platform
		if platformStr == "" {
			platformStr = defaultPlatform
		}
		p, err := v1.ParsePlatform(platformStr)
		if err != nil {
			return nil, &usageError{fmt.Sprintf("batch target %d: %v", i, err)}
		}
		if p.OS != "linux" {
			return nil, &usageError{fmt.Sprintf("batch target %d: only Linux image platforms are supported", i)}
		}
		contextPath, err := filepath.Abs(item.Context)
		if err != nil {
			return nil, err
		}
		dockerfile := item.Dockerfile
		if dockerfile == "" {
			dockerfile = "Dockerfile"
		}
		if !filepath.IsAbs(dockerfile) {
			dockerfile = filepath.Join(contextPath, dockerfile)
		}
		output, err := filepath.Abs(item.Output)
		if err != nil {
			return nil, err
		}
		cleanOutput := filepath.Clean(output)
		if seenOutputs[cleanOutput] {
			return nil, &usageError{fmt.Sprintf("duplicate batch output directory: %s", output)}
		}
		seenOutputs[cleanOutput] = true
		if _, err := os.Lstat(output); err == nil {
			return nil, fmt.Errorf("output already exists: %s", output)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		id := item.ID
		if id == "" {
			id = item.Dockerfile
			if id == "" {
				id = fmt.Sprintf("target-%d", i)
			}
		}
		stageConcurrency := item.StageConcurrency
		if stageConcurrency == 0 {
			stageConcurrency = defaultStageConcurrency
		}
		resolved = append(resolved, resolvedBatchTarget{
			ID:               id,
			Context:          contextPath,
			Dockerfile:       dockerfile,
			Target:           item.Target,
			Platform:         *p,
			BuildArgs:        item.BuildArgs,
			Output:           output,
			Timeout:          time.Duration(item.TimeoutMs) * time.Millisecond,
			StageConcurrency: stageConcurrency,
			Verify:           defaultVerify || item.Verify,
		})
	}
	return resolved, nil
}

type catalogWork struct {
	index      int
	target     resolvedBatchTarget
	ctx        context.Context
	cancel     context.CancelFunc
	hasTimeout bool
	prepared   *build.Prepared
	coverage   coverage.Report // Of a reused digest.
	staging    string
}

type batchFailure struct {
	index    int
	id       string
	err      error
	timedOut bool
}

func executeBatch(
	ctx context.Context,
	bases *build.BaseSelections,
	targets []resolvedBatchTarget,
	privateContexts []string,
	goProxyCfg depcache.GoProxyConfig,
	cache, syft string,
	mode catalogMode,
	strict, noShims bool,
	isolated isolation,
	targetConcurrency int,
	stdout, stderr io.Writer,
) (err error) {
	batchCtx, cancelBatch := context.WithCancel(ctx)
	defer cancelBatch()

	engineSHA, err := engineBinarySHA256(batchCtx, cache)
	if err != nil {
		return err
	}

	batchCache := build.NewBatchCache(privateContexts)
	defer func() {
		err = errors.Join(err, batchCache.Close())
	}()

	syncStderr := &lockedWriter{w: stderr}
	var outMu sync.Mutex
	emit := func(ev batchEvent) {
		data, marshalErr := json.Marshal(ev)
		if marshalErr != nil {
			return
		}
		outMu.Lock()
		_, _ = stdout.Write(append(data, '\n'))
		outMu.Unlock()
	}

	var failMu sync.Mutex
	var failure *batchFailure
	recordFailure := func(index int, id string, failErr error, timedOut bool) {
		failMu.Lock()
		if failure == nil {
			failure = &batchFailure{index: index, id: id, err: failErr, timedOut: timedOut}
			emit(batchEvent{
				Event:    "error",
				Index:    index,
				ID:       id,
				Error:    failErr.Error(),
				Code:     codeOf(failErr),
				TimedOut: timedOut,
			})
			cancelBatch()
		}
		failMu.Unlock()
	}

	var catalogCh chan catalogWork
	var catalogWG sync.WaitGroup
	if !mode.usesNative() {
		// Keep one external Syft process and bound the number of prepared
		// filesystems waiting for it with an unbuffered handoff.
		catalogCh = make(chan catalogWork)
		catalogWG.Go(func() {
			for job := range catalogCh {
				processBatchCatalog(batchCtx, job, cache, engineSHA, syft, mode, syncStderr, emit, recordFailure)
			}
		})
	}

	ch := make(chan int, len(targets))
	for i := range targets {
		ch <- i
	}
	close(ch)

	var wg sync.WaitGroup
	for range min(targetConcurrency, len(targets)) {
		wg.Go(func() {
			for i := range ch {
				if batchCtx.Err() != nil {
					return
				}
				runBatchTarget(batchCtx, bases, i, targets[i], batchCache, goProxyCfg, engineSHA, cache, syft, mode, strict, noShims, isolated, syncStderr, emit, recordFailure, catalogCh)
			}
		})
	}
	wg.Wait()
	if catalogCh != nil {
		close(catalogCh)
		catalogWG.Wait()
	}

	stats := batchCache.ContextStats()
	if stats.FilesHashed > 0 || stats.SelectionReuses > 0 {
		fmt.Fprintf(syncStderr, "batch context reuse: filesHashed=%d bytesHashed=%d selectionReuses=%d\n",
			stats.FilesHashed, stats.BytesHashed, stats.SelectionReuses)
	}

	failMu.Lock()
	recorded := failure
	failMu.Unlock()
	if recorded != nil {
		return fmt.Errorf("%s: %w", recorded.id, recorded.err)
	}
	return ctx.Err()
}

func runBatchTarget(
	batchCtx context.Context,
	bases *build.BaseSelections,
	index int,
	target resolvedBatchTarget,
	batchCache *build.BatchCache,
	goProxyCfg depcache.GoProxyConfig,
	engineSHA, cache, syft string,
	mode catalogMode,
	strict, noShims bool,
	isolated isolation,
	stderr io.Writer,
	emit func(batchEvent),
	recordFailure func(int, string, error, bool),
	catalogCh chan<- catalogWork,
) {
	emit(batchEvent{Event: "start", Index: index, ID: target.ID})
	targetCtx := batchCtx
	targetCancel := func() {}
	if target.Timeout > 0 {
		targetCtx, targetCancel = context.WithDeadline(batchCtx, time.Now().Add(target.Timeout))
	}

	if mkErr := os.MkdirAll(filepath.Dir(target.Output), 0755); mkErr != nil {
		targetCancel()
		if batchCtx.Err() == nil {
			recordFailure(index, target.ID, mkErr, false)
		}
		return
	}
	staging, mkErr := os.MkdirTemp(filepath.Dir(target.Output), ".bomscan-")
	if mkErr != nil {
		targetCancel()
		if batchCtx.Err() == nil {
			recordFailure(index, target.ID, mkErr, false)
		}
		return
	}

	sbomPath := filepath.Join(staging, "sbom.cdx.json")
	var report coverage.Report
	prepared, buildErr := build.Prepare(targetCtx, build.Options{
		Context:          target.Context,
		Dockerfile:       target.Dockerfile,
		Target:           target.Target,
		Cache:            cache,
		Artifacts:        staging,
		StageConcurrency: target.StageConcurrency,
		Platform:         target.Platform,
		Args:             target.BuildArgs,
		Log:              stderr,
		Batch:            batchCache,
		PrecheckedBases:  bases,
		EngineSHA256:     engineSHA,
		Verify:           target.Verify,
		Strict:           strict,
		NoShims:          noShims,
		NativeCatalog:    mode.usesNative(),
		IDMap:            isolated.idMap,
		RunNetwork:       isolated.network,
		Layers:           isolated.layers,
		GoProxyCache:     goProxyCfg,
		TryWarmReuse: func(reuseCtx context.Context, stackKey string, recordPhase func(string, float64)) (digest string, hit bool, err error) {
			digest, report, hit, err = tryWarmDigestReuse(reuseCtx, cache, syft, sbomPath, stackKey, mode, stderr, recordPhase)
			return digest, hit, err
		},
	})
	if buildErr != nil {
		targetCancel()
		_ = os.RemoveAll(staging)
		timedOut := target.Timeout > 0 && errors.Is(targetCtx.Err(), context.DeadlineExceeded) && batchCtx.Err() == nil
		if batchCtx.Err() == nil {
			recordFailure(index, target.ID, buildErr, timedOut)
		}
		return
	}
	job := catalogWork{
		index:      index,
		target:     target,
		ctx:        targetCtx,
		cancel:     targetCancel,
		hasTimeout: target.Timeout > 0,
		prepared:   prepared,
		coverage:   report,
		staging:    staging,
	}
	if catalogCh != nil {
		select {
		case catalogCh <- job:
			return
		case <-targetCtx.Done():
			// Handle the expired job here so cleanup and timeout reporting
			// never wait for the busy catalog worker.
		}
	}
	processBatchCatalog(batchCtx, job, cache, engineSHA, syft, mode, stderr, emit, recordFailure)
}

func processBatchCatalog(
	batchCtx context.Context,
	job catalogWork,
	cache, engineSHA, syft string,
	mode catalogMode,
	stderr io.Writer,
	emit func(batchEvent),
	recordFailure func(int, string, error, bool),
) {
	catalogCtx := job.ctx
	defer job.cancel()
	defer os.RemoveAll(job.staging)
	defer job.prepared.Close()

	if batchCtx.Err() != nil {
		return
	}
	if err := catalogCtx.Err(); err != nil {
		timedOut := job.hasTimeout && errors.Is(err, context.DeadlineExceeded) && batchCtx.Err() == nil
		if batchCtx.Err() == nil {
			recordFailure(job.index, job.target.ID, err, timedOut)
		}
		return
	}

	sbom := filepath.Join(job.staging, "sbom.cdx.json")
	result := catalogResult{digest: job.prepared.ReusedDigest, cached: true, coverage: job.coverage}
	if job.prepared.ReusedDigest == "" {
		var err error
		result, err = catalogBuild(catalogCtx, job.prepared, cache, engineSHA, syft, job.staging, sbom, mode, stderr)
		if err != nil {
			timedOut := job.hasTimeout && errors.Is(catalogCtx.Err(), context.DeadlineExceeded) && batchCtx.Err() == nil
			if batchCtx.Err() == nil {
				recordFailure(job.index, job.target.ID, err, timedOut)
			}
			return
		}
		if err := job.prepared.Close(); err != nil {
			if batchCtx.Err() == nil {
				recordFailure(job.index, job.target.ID, err, false)
			}
			return
		}
		writeStackDigest(cache, job.prepared.StackKey, result.digest, result.extraSHA, result.cataloger)
	}

	r, _, err := writeBuildReceipt(job.staging, job.target.Platform, job.prepared.Result, result.digest, result.cached, result.coverage)
	if err != nil {
		if batchCtx.Err() == nil {
			recordFailure(job.index, job.target.ID, err, false)
		}
		return
	}
	if err := catalogCtx.Err(); err != nil {
		timedOut := job.hasTimeout && errors.Is(err, context.DeadlineExceeded) && batchCtx.Err() == nil
		if batchCtx.Err() == nil {
			recordFailure(job.index, job.target.ID, err, timedOut)
		}
		return
	}
	if err := publish(job.staging, job.target.Output); err != nil {
		if batchCtx.Err() == nil {
			recordFailure(job.index, job.target.ID, err, false)
		}
		return
	}
	emit(batchEvent{Event: "done", Index: job.index, ID: job.target.ID, Receipt: &r})
}
