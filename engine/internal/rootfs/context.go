package rootfs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/moby/patternmatcher"
	"golang.org/x/sync/errgroup"
)

// racyStatWindow guards against reusing a cached selection digest for files
// whose kernel timestamps were written within the same coarse timer tick as the
// prior observation.
const racyStatWindow = 20 * time.Millisecond

// ContextOptions configures how ContextInputs verifies repeated COPY selections.
type ContextOptions struct {
	// ReuseDigests allows identical COPY selections inside a private checkout
	// shared across a batch to reuse their selection digest when current
	// membership, file identity/timestamps, symlink targets, and hardlink
	// topology match outside the coarse timestamp window. Keep false for
	// ordinary mutable host contexts.
	ReuseDigests bool
}

// ContextStats reports content hashing and selection-digest reuse counts.
type ContextStats struct {
	BytesHashed     int64
	FilesHashed     int64
	SelectionReuses int64
}

type cachedSelectionPlan struct {
	membersHash string
	digest      string
	observedAt  time.Time
	selected    []selection
}

// ContextInputs retains the first observed COPY inputs for one build.
// Input files stay on the host; only a cache miss copies their checked bytes.
// ContextInputs is safe for concurrent use by multiple stages.
type ContextInputs struct {
	root         *FS
	patterns     []string
	hasMatcher   bool
	reuseDigests bool
	mu           sync.Mutex
	observed     map[string]inputStamp
	covered      map[string]bool
	selections   map[string]string
	cachedPlans  map[string]*cachedSelectionPlan
	inFlight     map[string]chan struct{}
	bytesHashed  atomic.Int64
	filesHashed  atomic.Int64
	reuses       atomic.Int64
}

type inputStamp struct {
	info      fs.FileInfo
	digest    string
	rawDigest [sha256.Size]byte
	link      string
}

type CopyPlan struct {
	Digest   string
	context  *ContextInputs
	sources  []string
	selected []selection
}

func OpenContext(directory string, matcher *patternmatcher.PatternMatcher) (*ContextInputs, error) {
	return OpenContextWithOptions(directory, matcher, ContextOptions{})
}

func OpenContextWithOptions(directory string, matcher *patternmatcher.PatternMatcher, opts ContextOptions) (*ContextInputs, error) {
	root, err := Open(directory)
	if err != nil {
		return nil, err
	}
	var patterns []string
	if matcher != nil {
		raw := matcher.Patterns()
		patterns = make([]string, 0, len(raw))
		for _, p := range raw {
			value := p.String()
			if p.Exclusion() {
				value = "!" + value
			}
			patterns = append(patterns, value)
		}
	}
	return &ContextInputs{
		root: root, patterns: patterns, hasMatcher: matcher != nil, reuseDigests: opts.ReuseDigests,
		observed: make(map[string]inputStamp), covered: make(map[string]bool), selections: make(map[string]string),
		cachedPlans: make(map[string]*cachedSelectionPlan), inFlight: make(map[string]chan struct{}),
	}, nil
}

func (c *ContextInputs) Close() error { return c.root.Close() }

// Stats returns cumulative content-hashing and digest-reuse counters.
func (c *ContextInputs) Stats() ContextStats {
	return ContextStats{
		BytesHashed:     c.bytesHashed.Load(),
		FilesHashed:     c.filesHashed.Load(),
		SelectionReuses: c.reuses.Load(),
	}
}

// newMatcher returns an isolated PatternMatcher for one operation because
// patternmatcher.PatternMatcher compiles regexes lazily and is not safe for
// concurrent use.
func (c *ContextInputs) newMatcher() (*patternmatcher.PatternMatcher, error) {
	if !c.hasMatcher {
		return nil, nil
	}
	return patternmatcher.New(c.patterns)
}

func (c *ContextInputs) Plan(ctx context.Context, sources []string) (*CopyPlan, error) {
	matcher, err := c.newMatcher()
	if err != nil {
		return nil, err
	}
	selected, err := selectSources(ctx, c.root, sources, matcher)
	if err != nil {
		return nil, err
	}

	var inFlightKey string
	var inFlightCh chan struct{}
	if c.reuseDigests {
		selectionKey := strings.Join(sources, "\x00")
		members := selectionMembersHash(selected)
		for {
			c.mu.Lock()
			prev := c.cachedPlans[selectionKey]
			if prev != nil {
				_, _, verifyErr := c.verifySelectionLocked(sources, selected)
				c.mu.Unlock()
				if verifyErr != nil {
					return nil, verifyErr
				}
				if err := c.verifyReusablePlan(ctx, prev, members, selected); err != nil {
					return nil, err
				}
				c.reuses.Add(1)
				return &CopyPlan{
					Digest: prev.digest, context: c,
					sources: append([]string(nil), sources...), selected: selected,
				}, nil
			}
			if waitCh, busy := c.inFlight[selectionKey]; busy {
				c.mu.Unlock()
				select {
				case <-waitCh:
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			inFlightCh = make(chan struct{})
			c.inFlight[selectionKey] = inFlightCh
			inFlightKey = selectionKey
			c.mu.Unlock()
			break
		}
		defer func() {
			c.mu.Lock()
			delete(c.inFlight, inFlightKey)
			close(inFlightCh)
			c.mu.Unlock()
		}()
	}

	// Capture observation time before reading file bytes so any file modified in
	// the same coarse kernel timer tick as this scan fails the racy-stat guard
	// and falls back to byte verification on reuse.
	observedAt := time.Now()
	if err := c.inspectAll(ctx, selected); err != nil {
		return nil, err
	}

	h := sha256.New()
	links := make(map[fileIdentity]string)
	for i := range selected {
		// Followed links are walked from their target but copied under their own name.
		fmt.Fprintf(h, "selection %q %q\n", selected[i].name, selected[i].root)
		for j := range selected[i].entries {
			e := &selected[i].entries[j]
			size := e.info.Size()
			if e.info.IsDir() {
				size = 0
			}
			// Context ownership is normalized by COPY, just as in the former snapshot.
			fmt.Fprintf(h, "%q %d %d 0 0\n", e.name, e.info.Mode(), size)
			switch {
			case e.info.Mode()&os.ModeSymlink != 0:
				fmt.Fprintf(h, "%q\n", e.check.link)
			case e.info.Mode().IsRegular():
				h.Write(e.check.rawDigest[:])
			}
			if stat, ok := e.info.Sys().(*syscall.Stat_t); ok && e.info.Mode().IsRegular() && stat.Nlink > 1 {
				identity := fileIdentity{device: uint64(stat.Dev), inode: stat.Ino}
				first, ok := links[identity]
				if !ok {
					first = e.name
					links[identity] = first
				}
				fmt.Fprintf(h, "hardlink %q\n", first)
			}
		}
	}
	digest := hex.EncodeToString(h.Sum(nil))

	c.mu.Lock()
	defer c.mu.Unlock()
	key, members, err := c.verifySelectionLocked(sources, selected)
	if err != nil {
		return nil, err
	}
	for i := range selected {
		for j := range selected[i].entries {
			e := &selected[i].entries[j]
			stamp := *e.check
			if previous, ok := c.observed[e.name]; ok {
				if !previous.sameMetadata(stamp.info) || previous.digest != stamp.digest || previous.link != stamp.link {
					return nil, changedInput(e.name)
				}
			}
		}
	}
	c.selections[key] = members
	for i := range selected {
		for j := range selected[i].entries {
			e := &selected[i].entries[j]
			c.observed[e.name] = *e.check
		}
	}
	for _, s := range selected {
		if s.info.IsDir() {
			c.covered[s.root] = true
		}
	}
	if c.reuseDigests {
		if _, exists := c.cachedPlans[key]; !exists {
			c.cachedPlans[key] = &cachedSelectionPlan{
				membersHash: members,
				digest:      digest,
				observedAt:  observedAt,
				selected:    cloneSelections(selected),
			}
		}
	}
	return &CopyPlan{
		Digest: digest, context: c,
		sources: append([]string(nil), sources...), selected: selected,
	}, nil
}

func (c *ContextInputs) inspectAll(ctx context.Context, selected []selection) error {
	type task struct {
		entry *entry
		name  string
	}
	rc := newResolveCache(c.root)
	var regTasks []task
	for i := range selected {
		for j := range selected[i].entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			e := &selected[i].entries[j]
			resolved, err := rc.resolveParentChild(e.name)
			if err != nil {
				return err
			}
			switch {
			case e.info.Mode()&os.ModeSymlink != 0:
				link, err := c.root.Root.Readlink(resolved)
				if err != nil {
					return err
				}
				stamp := inputStamp{info: e.info, link: link}
				e.check = &stamp
			case e.info.Mode().IsRegular():
				regTasks = append(regTasks, task{entry: e, name: resolved})
			default:
				stamp := inputStamp{info: e.info}
				e.check = &stamp
			}
		}
	}
	if len(regTasks) == 0 {
		return nil
	}
	if len(regTasks) <= 8 || runtime.NumCPU() <= 1 {
		copyBuf := make([]byte, 256*1024)
		for _, t := range regTasks {
			stamp, err := c.inspectRegular(ctx, *t.entry, t.name, copyBuf)
			if err != nil {
				return err
			}
			t.entry.check = &stamp
		}
		return nil
	}
	workers := min(max(runtime.NumCPU(), 2), 8)
	if workers > len(regTasks) {
		workers = len(regTasks)
	}
	g, gctx := errgroup.WithContext(ctx)
	ch := make(chan task, workers*4)
	for range workers {
		g.Go(func() error {
			copyBuf := make([]byte, 256*1024)
			for t := range ch {
				stamp, err := c.inspectRegular(gctx, *t.entry, t.name, copyBuf)
				if err != nil {
					return err
				}
				t.entry.check = &stamp
			}
			return nil
		})
	}
	g.Go(func() error {
		defer close(ch)
		for _, t := range regTasks {
			select {
			case ch <- t:
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return nil
	})
	return g.Wait()
}

func cloneSelections(src []selection) []selection {
	out := make([]selection, len(src))
	for i := range src {
		out[i] = src[i]
		out[i].entries = append([]entry(nil), src[i].entries...)
	}
	return out
}

func (c *ContextInputs) verifyReusablePlan(ctx context.Context, prev *cachedSelectionPlan, members string, current []selection) error {
	if prev.membersHash != members || len(prev.selected) != len(current) {
		return changedInput(selectionNames(current))
	}
	rc := newResolveCache(c.root)
	var copyBuf []byte
	for i := range current {
		if current[i].name != prev.selected[i].name || current[i].root != prev.selected[i].root || len(current[i].entries) != len(prev.selected[i].entries) {
			return changedInput(current[i].name)
		}
		for j := range current[i].entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			cur := &current[i].entries[j]
			old := &prev.selected[i].entries[j]
			if cur.name != old.name || old.check == nil {
				return changedInput(cur.name)
			}
			if !sameExactStat(old.info, cur.info) {
				return changedInput(cur.name)
			}
			switch {
			case cur.info.Mode()&os.ModeSymlink != 0:
				name, err := rc.resolveParentChild(cur.name)
				if err != nil {
					return err
				}
				link, err := c.root.Root.Readlink(name)
				if err != nil {
					return err
				}
				if link != old.check.link {
					return changedInput(cur.name)
				}
			case cur.info.Mode().IsRegular():
				if isRacyTimestamp(cur.info, prev.observedAt) {
					if len(copyBuf) == 0 {
						copyBuf = make([]byte, 256*1024)
					}
					name, err := rc.resolveParentChild(cur.name)
					if err != nil {
						return err
					}
					stamp, err := c.inspectRegular(ctx, *cur, name, copyBuf)
					if err != nil {
						return err
					}
					if stamp.digest != old.check.digest || !sameExactStat(old.info, stamp.info) {
						return changedInput(cur.name)
					}
				}
			}
			cur.check = old.check
		}
	}
	return nil
}

func selectionNames(selected []selection) string {
	names := make([]string, 0, len(selected))
	for _, s := range selected {
		names = append(names, s.name)
	}
	return strings.Join(names, ", ")
}

func sameExactStat(beforeInfo, afterInfo fs.FileInfo) bool {
	if beforeInfo.Mode() != afterInfo.Mode() || (!afterInfo.IsDir() && beforeInfo.Size() != afterInfo.Size()) {
		return false
	}
	if afterInfo.IsDir() {
		return true
	}
	before, beforeOK := beforeInfo.Sys().(*syscall.Stat_t)
	after, afterOK := afterInfo.Sys().(*syscall.Stat_t)
	if !beforeOK || !afterOK {
		return false
	}
	return before.Dev == after.Dev &&
		before.Ino == after.Ino &&
		before.Mtim == after.Mtim &&
		before.Ctim == after.Ctim &&
		before.Nlink == after.Nlink
}

func isRacyTimestamp(info fs.FileInfo, observedAt time.Time) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	ctim := time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	mtim := time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	return observedAt.Sub(ctim) < racyStatWindow || observedAt.Sub(mtim) < racyStatWindow
}

func (c *ContextInputs) inspectRegular(ctx context.Context, e entry, resolvedName string, copyBuf []byte) (inputStamp, error) {
	stamp := inputStamp{info: e.info}
	in, err := c.root.Root.OpenFile(resolvedName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return stamp, err
	}
	info, statErr := in.Stat()
	if statErr != nil || !stamp.sameMetadata(info) {
		return stamp, errors.Join(changedInput(e.name), statErr, in.Close())
	}
	h := sha256.New()
	n, readErr := io.CopyBuffer(h, &contextReader{ctx: ctx, r: in}, copyBuf)
	c.filesHashed.Add(1)
	c.bytesHashed.Add(n)
	after, statErr := in.Stat()
	if statErr == nil && !stamp.sameMetadata(after) {
		statErr = changedInput(e.name)
	}
	err = errors.Join(readErr, statErr, in.Close())
	h.Sum(stamp.rawDigest[:0])
	stamp.digest = hex.EncodeToString(stamp.rawDigest[:])
	return stamp, err
}

func selectionMembersHash(selected []selection) string {
	h := sha256.New()
	for _, s := range selected {
		fmt.Fprintf(h, "selection %q %q\n", s.name, s.root)
		for _, e := range s.entries {
			fmt.Fprintf(h, "%q\n", e.name)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *ContextInputs) verifySelectionLocked(sources []string, selected []selection) (string, string, error) {
	key := strings.Join(sources, "\x00")
	members := selectionMembersHash(selected)
	if previous, ok := c.selections[key]; ok && previous != members {
		return "", "", changedInput(strings.Join(sources, ", "))
	}
	present := make(map[string]bool)
	for _, s := range selected {
		for _, e := range s.entries {
			present[e.name] = true
			if _, exists := c.observed[e.name]; exists {
				continue
			}
			for parent := e.name; ; parent = path.Dir(parent) {
				if c.covered[parent] {
					return "", "", changedInput(e.name)
				}
				if parent == "." {
					break
				}
			}
		}
	}
	for name := range c.observed {
		for _, s := range selected {
			if s.info.IsDir() && (s.root == "." || strings.HasPrefix(name, s.root+"/")) && !present[name] {
				return "", "", changedInput(name)
			}
		}
	}
	return key, members, nil
}

func (p *CopyPlan) Copy(ctx context.Context, directory, destination string, uid, gid int) error {
	if !p.context.reuseDigests {
		matcher, err := p.context.newMatcher()
		if err != nil {
			return err
		}
		current, err := selectSources(ctx, p.context.root, p.sources, matcher)
		if err != nil {
			return err
		}
		p.context.mu.Lock()
		key, members, err := p.context.verifySelectionLocked(p.sources, current)
		if err == nil {
			p.context.selections[key] = members
		}
		p.context.mu.Unlock()
		if err != nil {
			return err
		}
	}
	dest, err := Open(directory)
	if err != nil {
		return err
	}
	defer dest.Close()
	return copySelected(ctx, p.context.root, dest, p.selected, destination, uid, gid, !p.context.reuseDigests)
}

func (s inputStamp) sameMetadata(info fs.FileInfo) bool {
	if info.Mode() != s.info.Mode() || (!info.IsDir() && info.Size() != s.info.Size()) {
		return false
	}
	if info.IsDir() {
		return true
	}
	before, beforeOK := s.info.Sys().(*syscall.Stat_t)
	after, afterOK := info.Sys().(*syscall.Stat_t)
	if beforeOK && afterOK {
		return before.Mtim == after.Mtim && before.Ctim == after.Ctim && before.Nlink == after.Nlink
	}
	return s.info.ModTime() == info.ModTime()
}

func changedInput(name string) error {
	return fmt.Errorf("build context changed after first observation: %q", name)
}
