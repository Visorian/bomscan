package build

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func waitForBatchWaiter(t *testing.T, bc *BatchCache, cacheRoot, reference string, platform v1.Platform) {
	t.Helper()
	canonical, ok := canonicalBaseRef(reference)
	if !ok {
		t.Fatalf("invalid reference %q", reference)
	}
	key := baseCacheKey{cacheRoot: cleanCacheRoot(cacheRoot), reference: canonical, platform: platform.String()}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bc.baseMu.Lock()
		call := bc.baseCalls[key]
		joined := call != nil && call.waiters > 0
		bc.baseMu.Unlock()
		if joined {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for concurrent waiter to join in-flight base call")
}

func TestBatchCacheResolveBaseDedupAndIsolation(t *testing.T) {
	platform := v1.Platform{OS: "linux", Architecture: "amd64"}

	t.Run("deduplicates canonical tag spellings across targets", func(t *testing.T) {
		bc := NewBatchCache(nil)
		defer bc.Close()

		var calls atomic.Int32
		resolve := func() (state, string, bool, error) {
			n := calls.Add(1)
			return state{Key: "k1", Layers: []string{"/layer"}}, "sha256:aaa", n == 1, nil
		}

		s1, d1, m1, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, resolve)
		if err != nil || d1 != "sha256:aaa" || !m1 {
			t.Fatalf("first resolve = (%+v, %q, %v, %v)", s1, d1, m1, err)
		}
		s2, d2, m2, err := bc.resolveBase(context.Background(), "/cache-a", "docker.io/oven/bun:1.4.4", platform, resolve)
		if err != nil || d2 != "sha256:aaa" || m2 {
			t.Fatalf("second resolve = (%+v, %q, %v, %v)", s2, d2, m2, err)
		}
		if calls.Load() != 1 {
			t.Fatalf("resolve called %d times for canonical equivalent tags, want 1", calls.Load())
		}
		// Different cache root must not share resolved state.
		if _, _, _, err := bc.resolveBase(context.Background(), "/cache-b", "oven/bun:1.4.4", platform, resolve); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 2 {
			t.Fatalf("resolve called %d times across distinct cache roots, want 2", calls.Load())
		}
	})

	t.Run("failed resolution is not cached", func(t *testing.T) {
		bc := NewBatchCache(nil)
		defer bc.Close()

		var calls atomic.Int32
		wantErr := errors.New("transient registry failure")
		_, _, _, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
			calls.Add(1)
			return state{}, "", false, wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("first err = %v, want %v", err, wantErr)
		}
		_, d, _, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
			calls.Add(1)
			return state{Key: "ok"}, "sha256:bbb", false, nil
		})
		if err != nil || d != "sha256:bbb" || calls.Load() != 2 {
			t.Fatalf("retry after failure = (%q, %v, calls=%d)", d, err, calls.Load())
		}
	})

	t.Run("waiter retries when in-flight leader context cancels", func(t *testing.T) {
		bc := NewBatchCache(nil)
		defer bc.Close()

		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		leaderEntered := make(chan struct{})
		var calls atomic.Int32

		var wg sync.WaitGroup
		wg.Add(1)
		var leaderErr error
		go func() {
			defer wg.Done()
			_, _, _, leaderErr = bc.resolveBase(leaderCtx, "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
				calls.Add(1)
				close(leaderEntered)
				<-leaderCtx.Done()
				return state{}, "", false, leaderCtx.Err()
			})
		}()

		<-leaderEntered
		waiterDone := make(chan error, 1)
		var waiterDigest string
		go func() {
			_, d, _, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
				calls.Add(1)
				return state{Key: "retried"}, "sha256:ccc", false, nil
			})
			waiterDigest = d
			waiterDone <- err
		}()

		waitForBatchWaiter(t, bc, "/cache-a", "oven/bun:1.4.4", platform)
		cancelLeader()
		wg.Wait()
		if !errors.Is(leaderErr, context.Canceled) {
			t.Fatalf("leaderErr = %v, want context.Canceled", leaderErr)
		}
		if err := <-waiterDone; err != nil {
			t.Fatalf("waiter failed after leader cancel: %v", err)
		}
		if waiterDigest != "sha256:ccc" || calls.Load() != 2 {
			t.Fatalf("waiter digest=%q calls=%d, want sha256:ccc and 2", waiterDigest, calls.Load())
		}
	})

	t.Run("waiter does not retry a network deadline error from a live leader", func(t *testing.T) {
		bc := NewBatchCache(nil)
		defer bc.Close()

		leaderEntered := make(chan struct{})
		releaseLeader := make(chan struct{})
		var calls atomic.Int32
		netTimeout := fmt.Errorf("registry dial: %w", context.DeadlineExceeded)

		var wg sync.WaitGroup
		wg.Add(1)
		var leaderErr error
		go func() {
			defer wg.Done()
			_, _, _, leaderErr = bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
				calls.Add(1)
				close(leaderEntered)
				<-releaseLeader
				return state{}, "", false, netTimeout
			})
		}()

		<-leaderEntered
		waiterDone := make(chan error, 1)
		go func() {
			_, _, _, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
				calls.Add(1)
				return state{Key: "unexpected-retry"}, "sha256:bad", false, nil
			})
			waiterDone <- err
		}()

		waitForBatchWaiter(t, bc, "/cache-a", "oven/bun:1.4.4", platform)
		close(releaseLeader)
		wg.Wait()
		waiterErr := <-waiterDone
		if !errors.Is(leaderErr, context.DeadlineExceeded) || !errors.Is(waiterErr, context.DeadlineExceeded) {
			t.Fatalf("leaderErr=%v waiterErr=%v, want context.DeadlineExceeded", leaderErr, waiterErr)
		}
		if calls.Load() != 1 {
			t.Fatalf("waiter retried a live leader's network timeout: calls=%d, want 1", calls.Load())
		}
	})

	t.Run("resolver panic finalizes in-flight entry and wakes waiters while preserving panic", func(t *testing.T) {
		bc := NewBatchCache(nil)
		defer bc.Close()

		leaderEntered := make(chan struct{})
		releaseLeader := make(chan struct{})
		var recovered any
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { recovered = recover() }()
			_, _, _, _ = bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
				close(leaderEntered)
				<-releaseLeader
				panic("boom")
			})
		}()

		<-leaderEntered
		waiterDone := make(chan error, 1)
		go func() {
			_, _, _, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
				return state{}, "", false, nil
			})
			waiterDone <- err
		}()

		waitForBatchWaiter(t, bc, "/cache-a", "oven/bun:1.4.4", platform)
		close(releaseLeader)
		wg.Wait()
		if recovered != "boom" {
			t.Fatalf("recovered panic = %v, want boom", recovered)
		}
		if err := <-waiterDone; !errors.Is(err, errBaseResolvePanicked) {
			t.Fatalf("waiter err = %v, want errBaseResolvePanicked", err)
		}
		// Cache must remain usable after leader panic cleanup.
		_, d, _, err := bc.resolveBase(context.Background(), "/cache-a", "oven/bun:1.4.4", platform, func() (state, string, bool, error) {
			return state{Key: "after-panic"}, "sha256:ddd", false, nil
		})
		if err != nil || d != "sha256:ddd" {
			t.Fatalf("subsequent resolve after panic = (%q, %v)", d, err)
		}
	})
}
