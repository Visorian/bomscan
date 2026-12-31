package build

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Visorian/bomscan/engine/internal/recipe"
)

func TestScheduleDependenciesCacheMountSerialization(t *testing.T) {
	dockerfile := `FROM scratch AS a
RUN --mount=type=cache,id=shared,target=/cache echo a
FROM scratch AS b
RUN --mount=type=cache,id=other,target=/other echo b
FROM scratch AS c
RUN --mount=type=cache,id=shared,target=/cache echo c
FROM scratch AS dyn
ARG CACHE_ID=shared
RUN --mount=type=cache,id=${CACHE_ID},target=/cache echo dyn
FROM scratch AS after_dyn
RUN --mount=type=cache,id=other,target=/other echo after_dyn
FROM scratch AS no_cache
RUN echo independent
FROM scratch AS unreachable
RUN --mount=type=cache,id=shared,target=/cache echo unreachable
FROM scratch AS final
COPY --from=a /a /a
COPY --from=b /b /b
COPY --from=c /c /c
COPY --from=dyn /d /d
COPY --from=after_dyn /e /e
COPY --from=no_cache /n /n
`
	r, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := r.PlanGraph("final")
	if err != nil {
		t.Fatal(err)
	}
	_, _, deps := scheduleStages(r, plan)
	// Stages: 0=a, 1=b, 2=c, 3=dyn, 4=after_dyn, 5=no_cache, 6=unreachable, 7=final
	if _, ok := deps[6]; ok {
		t.Fatalf("unreachable stage 6 present in schedule deps: %v", deps)
	}
	if len(deps[0]) != 0 || len(deps[1]) != 0 || len(deps[5]) != 0 {
		t.Fatalf("independent stages got spurious deps: a=%v b=%v no_cache=%v", deps[0], deps[1], deps[5])
	}
	if !reflect.DeepEqual(deps[2], []int{0}) {
		t.Fatalf("c deps = %v, want [0] (same shared cache)", deps[2])
	}
	// dyn must depend on latest writers for both "shared" (2=c) and "other" (1=b)
	if len(deps[3]) != 2 {
		t.Fatalf("dyn deps = %v, want 2 predecessors (b and c)", deps[3])
	}
	if !reflect.DeepEqual(deps[4], []int{3}) {
		t.Fatalf("after_dyn deps = %v, want [3] (after dynamic cache stage)", deps[4])
	}
}

func TestScheduleTreatsVariableMountOptionsAsAnyCache(t *testing.T) {
	r, err := recipe.Parse(strings.NewReader(`FROM scratch AS writer
RUN --mount=type=cache,id=shared,target=/cache echo a
FROM scratch
ARG OWNER=1000
RUN --mount=type=cache,id=shared,target=/cache,uid=$OWNER echo b
COPY --from=writer /a /a
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := r.PlanGraph("")
	if err != nil {
		t.Fatal(err)
	}
	tasks, order, deps := scheduleStages(r, plan)
	for _, id := range order {
		if task := tasks[id]; task.stage == 1 && task.start == 0 && !slices.Contains(deps[id], 0) {
			t.Errorf("the second stage shares a cache with the first but starts with %v", deps[id])
		}
	}
}

func TestRunStageDAGConcurrencyCapAndOrder(t *testing.T) {
	// 0, 1, 2, 3 are independent; 4 depends on 0 and 1; 5 depends on 2, 3, 4.
	order := []int{0, 1, 2, 3, 4, 5}
	deps := map[int][]int{
		0: nil,
		1: nil,
		2: nil,
		3: nil,
		4: {0, 1},
		5: {2, 3, 4},
	}

	var active, peak atomic.Int32
	published := make([]atomic.Bool, 6)
	bothRunning := make(chan struct{})
	var bothOnce sync.Once

	err := runStageDAG(
		t.Context(),
		order,
		deps,
		2,
		func(ctx context.Context, idx int) (int, error) {
			for _, dep := range deps[idx] {
				if !published[dep].Load() {
					return 0, errors.New("consumer started before dependency published")
				}
			}
			cur := active.Add(1)
			for {
				prev := peak.Load()
				if cur <= prev || peak.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur == 2 {
				bothOnce.Do(func() { close(bothRunning) })
			}
			if idx == 0 || idx == 1 {
				select {
				case <-bothRunning:
				case <-time.After(2 * time.Second):
					active.Add(-1)
					return 0, errors.New("independent stages did not overlap")
				case <-ctx.Done():
					active.Add(-1)
					return 0, ctx.Err()
				}
			}
			time.Sleep(10 * time.Millisecond)
			active.Add(-1)
			return idx + 100, nil
		},
		func(idx int, _ int) {
			published[idx].Store(true)
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := peak.Load(); got != 2 {
		t.Fatalf("peak concurrency = %d, want 2", got)
	}
	for i := range published {
		if !published[i].Load() {
			t.Fatalf("stage %d was not published", i)
		}
	}
}

func TestRunStageDAGCancelsAndJoinsSiblingsOnFailure(t *testing.T) {
	order := []int{0, 1, 2}
	deps := map[int][]int{0: nil, 1: nil, 2: {0, 1}}

	siblingStarted := make(chan struct{})
	var siblingExited atomic.Bool
	var consumerStarted atomic.Bool
	sentinel := errors.New("stage 1 boom")

	err := runStageDAG(
		t.Context(),
		order,
		deps,
		2,
		func(ctx context.Context, idx int) (string, error) {
			switch idx {
			case 0:
				close(siblingStarted)
				<-ctx.Done()
				time.Sleep(20 * time.Millisecond)
				siblingExited.Store(true)
				return "", ctx.Err()
			case 1:
				<-siblingStarted
				return "", sentinel
			default:
				consumerStarted.Store(true)
				return "", nil
			}
		},
		func(int, string) {},
		nil,
	)
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want %v", err, sentinel)
	}
	if !siblingExited.Load() {
		t.Fatal("runStageDAG returned before sibling exited")
	}
	if consumerStarted.Load() {
		t.Fatal("consumer started after sibling failure")
	}
}

// The next attempt reuses what a stage finishes, unless the build fails anyway.
func TestRunStageDAGFinishesStagesBeforeAnotherAttempt(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name    string
		sibling error
	}{{"sibling succeeds", nil}, {"sibling needs a compiler", &compilersNeeded{runs: []string{"0:2"}}}, {"sibling fails", boom}} {
		t.Run(tc.name, func(t *testing.T) {
			needed := make(chan struct{})
			err := runStageDAG(t.Context(), []int{0, 1, 2}, map[int][]int{2: {0}}, 2,
				func(ctx context.Context, index int) (string, error) {
					switch index {
					case 0:
						<-needed
						time.Sleep(20 * time.Millisecond)
						return "", errors.Join(ctx.Err(), tc.sibling)
					case 1:
						defer close(needed)
						return "", fmt.Errorf("wrapped: %w", &compilersNeeded{runs: []string{"1:0"}})
					default:
						t.Error("a stage started after the attempt had failed")
						return "", nil
					}
				}, func(int, string) {}, nil)
			need, ok := errors.AsType[*compilersNeeded](err)
			if tc.sibling == boom {
				if ok || !errors.Is(err, boom) {
					t.Fatalf("err = %v, want only %v", err, boom)
				}
				return
			}
			want := 1
			if tc.sibling != nil {
				want = 2
			}
			if !ok || len(need.runs) != want {
				t.Fatalf("err = %v with %+v, want %d RUNs", err, need, want)
			}
		})
	}
}
