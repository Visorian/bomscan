package build

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/patternmatcher"
)

// BaseSelections carries verified platform image digests from host preflight
// to the worker in the same CLI invocation. Only the host writes the map.
type BaseSelections struct {
	mu      sync.Mutex
	Digests map[string]v1.Hash
}

func (b *BaseSelections) record(reference string, platform v1.Platform, digest v1.Hash) {
	if b == nil || strings.Contains(reference, "@") {
		return
	}
	canonical, ok := canonicalBaseRef(reference)
	if !ok {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.Digests == nil {
		b.Digests = make(map[string]v1.Hash)
	}
	b.Digests[platform.String()+"\n"+canonical] = digest
}

func (b *BaseSelections) resolve(reference string, platform v1.Platform) string {
	if b == nil || len(b.Digests) == 0 {
		return reference
	}
	canonical, ok := canonicalBaseRef(reference)
	if ok {
		if digest, found := b.Digests[platform.String()+"\n"+canonical]; found {
			return reference + "@" + digest.String()
		}
	}
	return reference
}

type baseCacheKey struct {
	cacheRoot string
	reference string
	platform  string
}

type unpackedBaseKey struct {
	cacheRoot string
	baseKey   string
}

type cachedBase struct {
	state  state
	digest string
}

var errBaseResolvePanicked = errors.New("base image resolution panicked")

type batchBaseCall struct {
	done           chan struct{}
	state          state
	digest         string
	err            error
	leaderCanceled bool
	waiters        int
}

type stepCacheKey struct {
	cacheRoot string
	key       string
}

type batchStepCall struct {
	done           chan struct{}
	state          state
	err            error
	leaderCanceled bool
}

type contextCacheKey struct {
	dir       string
	ignoreKey string
}

// BatchCache shares verified base resolutions, in-flight snapshot builds, and
// private-checkout COPY selection state across targets built inside one
// multi-target batch. Mutable registry tags are deduplicated in memory only for
// the lifetime of this batch and are never persisted across invocations.
type BatchCache struct {
	privateContexts map[string]bool

	baseMu        sync.Mutex
	resolvedBases map[baseCacheKey]cachedBase
	baseCalls     map[baseCacheKey]*batchBaseCall
	unpackedBases map[unpackedBaseKey]struct{}

	stepMu    sync.Mutex
	stepCalls map[stepCacheKey]*batchStepCall

	ctxMu    sync.Mutex
	contexts map[contextCacheKey]*rootfs.ContextInputs
}

// NewBatchCache constructs a BatchCache. Context directories listed in
// privateContexts are trusted as private to this batch (such as a fresh server
// checkout) and may reuse verified COPY selection digests for matching
// (context, effective-ignore) pairs.
func NewBatchCache(privateContexts []string) *BatchCache {
	private := make(map[string]bool, len(privateContexts))
	for _, dir := range privateContexts {
		if dir == "" {
			continue
		}
		if abs, err := filepath.Abs(dir); err == nil {
			private[filepath.Clean(abs)] = true
		}
	}
	return &BatchCache{
		privateContexts: private,
		resolvedBases:   make(map[baseCacheKey]cachedBase),
		baseCalls:       make(map[baseCacheKey]*batchBaseCall),
		unpackedBases:   make(map[unpackedBaseKey]struct{}),
		stepCalls:       make(map[stepCacheKey]*batchStepCall),
		contexts:        make(map[contextCacheKey]*rootfs.ContextInputs),
	}
}

// runStepSingleflight deduplicates concurrent builds of the exact same snapshot
// key across concurrent targets in a batch without flock polling latency.
func (b *BatchCache) runStepSingleflight(
	ctx context.Context,
	cacheRoot, snapKey string,
	execute func() (state, bool, error),
) (state, bool, error) {
	if b == nil {
		return execute()
	}
	k := stepCacheKey{cacheRoot: cleanCacheRoot(cacheRoot), key: snapKey}
	for {
		if err := ctx.Err(); err != nil {
			return state{}, false, err
		}
		b.stepMu.Lock()
		if call, inflight := b.stepCalls[k]; inflight {
			b.stepMu.Unlock()
			select {
			case <-call.done:
				if call.err == nil {
					return clone(call.state), false, nil
				}
				if call.leaderCanceled && ctx.Err() == nil {
					continue
				}
				return state{}, false, call.err
			case <-ctx.Done():
				return state{}, false, ctx.Err()
			}
		}
		call := &batchStepCall{done: make(chan struct{})}
		b.stepCalls[k] = call
		b.stepMu.Unlock()

		st, missed, err := func() (st state, missed bool, err error) {
			finished := false
			defer func() {
				b.stepMu.Lock()
				if !finished {
					call.err = errors.New("snapshot step panicked")
				} else {
					if err == nil {
						call.state = clone(st)
					}
					call.err = err
					call.leaderCanceled = err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err())
				}
				delete(b.stepCalls, k)
				close(call.done)
				b.stepMu.Unlock()
			}()
			st, missed, err = execute()
			finished = true
			return st, missed, err
		}()
		return st, missed, err
	}
}

func (b *BatchCache) isPrivateContext(dir string) (string, bool) {
	if b == nil || len(b.privateContexts) == 0 {
		return "", false
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	clean := filepath.Clean(abs)
	return clean, b.privateContexts[clean]
}

func (b *BatchCache) contextFor(dir string, matcher *patternmatcher.PatternMatcher, patterns []string) (*rootfs.ContextInputs, bool, error) {
	clean, private := b.isPrivateContext(dir)
	if !private {
		inputs, err := rootfs.OpenContext(dir, matcher)
		return inputs, true, err
	}
	key := contextCacheKey{
		dir:       clean,
		ignoreKey: strings.Join(patterns, "\x00"),
	}
	b.ctxMu.Lock()
	defer b.ctxMu.Unlock()
	if existing, ok := b.contexts[key]; ok {
		return existing, false, nil
	}
	inputs, err := rootfs.OpenContextWithOptions(clean, matcher, rootfs.ContextOptions{ReuseDigests: true})
	if err != nil {
		return nil, false, err
	}
	b.contexts[key] = inputs
	return inputs, false, nil
}

// baseRefKey is the canonical form of reference, or reference itself without one.
func baseRefKey(reference string) string {
	if canonical, ok := canonicalBaseRef(reference); ok {
		return canonical
	}
	return reference
}

func canonicalBaseRef(reference string) (string, bool) {
	if reference == "scratch" {
		return "scratch", true
	}
	ref, err := name.ParseReference(reference)
	if err != nil {
		return "", false
	}
	return ref.Name(), true
}

func cleanCacheRoot(cacheRoot string) string {
	if cacheRoot == "" {
		return ""
	}
	if abs, err := filepath.Abs(cacheRoot); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(cacheRoot)
}

// resolveBase deduplicates base resolution across targets and concurrent
// callers within one BatchCache by canonical (cacheRoot, reference, platform).
// A warm miss ends the entire host precheck. Share it with late arrivals
// until cancellation reaches them. A worker retries failed resolutions,
// including when an in-flight leader's context expires before a waiter's.
func (b *BatchCache) resolveBase(
	ctx context.Context,
	cacheRoot, reference string,
	platform v1.Platform,
	resolve func() (state, string, bool, error),
) (state, string, bool, error) {
	if b == nil {
		return resolve()
	}
	canonical, ok := canonicalBaseRef(reference)
	if !ok {
		return resolve()
	}
	key := baseCacheKey{
		cacheRoot: cleanCacheRoot(cacheRoot),
		reference: canonical,
		platform:  platform.String(),
	}
	for {
		if err := ctx.Err(); err != nil {
			return state{}, "", false, err
		}
		b.baseMu.Lock()
		if entry, hit := b.resolvedBases[key]; hit {
			b.baseMu.Unlock()
			return clone(entry.state), entry.digest, false, nil
		}
		if call, inflight := b.baseCalls[key]; inflight {
			call.waiters++
			b.baseMu.Unlock()
			select {
			case <-call.done:
				if call.err == nil {
					return clone(call.state), call.digest, false, nil
				}
				if call.leaderCanceled {
					if ctx.Err() == nil {
						continue
					}
					return state{}, "", false, ctx.Err()
				}
				return state{}, "", false, call.err
			case <-ctx.Done():
				return state{}, "", false, ctx.Err()
			}
		}
		call := &batchBaseCall{done: make(chan struct{})}
		b.baseCalls[key] = call
		b.baseMu.Unlock()

		s, digest, missed, err := func() (s state, digest string, missed bool, err error) {
			finished := false
			defer func() {
				b.baseMu.Lock()
				if !finished {
					call.err = errBaseResolvePanicked
				} else {
					if err == nil {
						b.resolvedBases[key] = cachedBase{state: clone(s), digest: digest}
						call.state = clone(s)
						call.digest = digest
					}
					call.err = err
					call.leaderCanceled = err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err())
				}
				if !errors.Is(call.err, errWarmMiss) {
					delete(b.baseCalls, key)
				}
				close(call.done)
				b.baseMu.Unlock()
			}()
			s, digest, missed, err = resolve()
			finished = true
			return s, digest, missed, err
		}()

		if err != nil {
			return state{}, "", false, err
		}
		return s, digest, missed, nil
	}
}

func (b *BatchCache) hasUnpackedBase(cacheRoot, baseKey string) bool {
	if b == nil {
		return false
	}
	key := unpackedBaseKey{cacheRoot: cleanCacheRoot(cacheRoot), baseKey: baseKey}
	b.baseMu.Lock()
	_, ok := b.unpackedBases[key]
	b.baseMu.Unlock()
	return ok
}

func (b *BatchCache) markUnpackedBase(cacheRoot, baseKey string) {
	if b == nil {
		return
	}
	key := unpackedBaseKey{cacheRoot: cleanCacheRoot(cacheRoot), baseKey: baseKey}
	b.baseMu.Lock()
	b.unpackedBases[key] = struct{}{}
	b.baseMu.Unlock()
}

// ContextStats returns cumulative COPY hashing and selection-digest reuse
// counts across all shared private contexts in this batch.
func (b *BatchCache) ContextStats() rootfs.ContextStats {
	if b == nil {
		return rootfs.ContextStats{}
	}
	b.ctxMu.Lock()
	defer b.ctxMu.Unlock()
	var total rootfs.ContextStats
	for _, inputs := range b.contexts {
		s := inputs.Stats()
		total.BytesHashed += s.BytesHashed
		total.FilesHashed += s.FilesHashed
		total.SelectionReuses += s.SelectionReuses
	}
	return total
}

// Close closes all shared context directory handles owned by this batch.
func (b *BatchCache) Close() error {
	if b == nil {
		return nil
	}
	b.ctxMu.Lock()
	defer b.ctxMu.Unlock()
	var err error
	for key, inputs := range b.contexts {
		err = errors.Join(err, inputs.Close())
		delete(b.contexts, key)
	}
	return err
}
