package cachefs_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
)

func TestLockContentionAndCancel(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "cache-shared")
	unlock, err := cachefs.Lock(t.Context(), lockPath)
	if err != nil {
		t.Fatal(err)
	}

	waitCtx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err := cachefs.Lock(waitCtx, lockPath); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended lock err = %v, want DeadlineExceeded", err)
	}

	acquired := make(chan error, 1)
	go func() {
		rel, err := cachefs.Lock(t.Context(), lockPath)
		if err == nil {
			rel()
		}
		acquired <- err
	}()
	time.Sleep(40 * time.Millisecond)
	select {
	case err := <-acquired:
		t.Fatalf("lock acquired while still held: %v", err)
	default:
	}
	unlock()
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatalf("waiter failed after unlock: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not acquire lock after unlock")
	}
}
