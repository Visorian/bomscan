package provenance

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sys/unix"
)

type observedFile struct {
	exists         bool
	regular        bool
	size           int64
	digest         string
	digestComputed bool
	touchedDirs    []string
	touchedLeaves  []string
}

type observedList struct {
	files []string
	deps  []observedFile
}

type stageSnapshot struct {
	layers []string
	parent *stageSnapshot
	files  map[string]observedFile
	lists  map[packageIdentity]observedList
}

func isLayerSuffix(ancestor, descendant []string) bool {
	if len(ancestor) == 0 || len(descendant) < len(ancestor) {
		return false
	}
	return slices.Equal(descendant[len(descendant)-len(ancestor):], ancestor)
}

func hasDescendantStage(stages []Stage, index int) bool {
	layers := stages[index].Layers
	if len(layers) == 0 {
		return false
	}
	for j := index + 1; j < len(stages); j++ {
		if isLayerSuffix(layers, stages[j].Layers) {
			return true
		}
	}
	return false
}

func findAncestorSnapshot(snapshots []*stageSnapshot, layers []string) (*stageSnapshot, []string) {
	if len(layers) == 0 {
		return nil, nil
	}
	var best *stageSnapshot
	for _, snap := range snapshots {
		if isLayerSuffix(snap.layers, layers) {
			if best == nil || len(snap.layers) > len(best.layers) {
				best = snap
			}
		}
	}
	if best == nil {
		return nil, nil
	}
	return best, layers[:len(layers)-len(best.layers)]
}

type tracedNode struct {
	exists bool
	mode   fs.FileMode
	size   int64
	link   string
	ok     bool
}

type stageTracer struct {
	root  *rootfs.FS
	cache map[string]tracedNode
}

func newStageTracer(root *rootfs.FS) *stageTracer {
	return &stageTracer{root: root, cache: make(map[string]tracedNode, 256)}
}

func (t *stageTracer) lstat(candidate string) tracedNode {
	if node, ok := t.cache[candidate]; ok {
		return node
	}
	info, err := t.root.Root.Lstat(candidate)
	if errors.Is(err, fs.ErrNotExist) {
		node := tracedNode{exists: false, ok: true}
		t.cache[candidate] = node
		return node
	}
	if err != nil {
		node := tracedNode{ok: false}
		t.cache[candidate] = node
		return node
	}
	node := tracedNode{exists: true, mode: info.Mode(), size: info.Size(), ok: true}
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := t.root.Root.Readlink(candidate)
		if err != nil {
			node = tracedNode{ok: false}
			t.cache[candidate] = node
			return node
		}
		node.link = link
	}
	t.cache[candidate] = node
	return node
}

func isTraceableCleanPath(clean string) bool {
	if clean == "" || clean == "." || len(clean) >= 4096 {
		return false
	}
	offset := 0
	for {
		slash := strings.IndexByte(clean[offset:], '/')
		var seg string
		if slash < 0 {
			seg = clean[offset:]
		} else {
			seg = clean[offset : offset+slash]
		}
		if len(seg) > 255 {
			return false
		}
		if slash < 0 {
			return true
		}
		offset += slash + 1
	}
}

// tracePath resolves path.Clean(name) inside the stage root with RESOLVE_IN_ROOT
// semantics (O_NOFOLLOW on the final component when followFinal is false) and
// records every traversed directory and leaf/symlink needed to prove the lookup
// unchanged across added overlayfs upper layers. Any invalid path (such as one
// containing NUL bytes or overlong components), symlink target containing "..",
// or unexpected error returns cacheable=false so the caller falls back to the
// ordinary lookup path without caching.
func (t *stageTracer) tracePath(name string, followFinal bool) (observedFile, bool) {
	if strings.IndexByte(name, 0) >= 0 {
		return observedFile{}, false
	}
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if !isTraceableCleanPath(clean) {
		return observedFile{}, false
	}
	// Fast path: walk prefixes of clean without allocating component slices
	// unless a symlink rewrites the path.
	var dirs []string
	var leaves []string
	offset := 0
	for {
		slash := strings.IndexByte(clean[offset:], '/')
		var candidate string
		var isLast bool
		if slash < 0 {
			candidate = clean
			isLast = true
		} else {
			candidate = clean[:offset+slash]
			offset += slash + 1
		}
		node := t.lstat(candidate)
		if !node.ok {
			return observedFile{}, false
		}
		if !node.exists {
			leaves = append(leaves, candidate)
			return observedFile{exists: false, touchedDirs: dirs, touchedLeaves: leaves}, true
		}
		if node.mode&os.ModeSymlink != 0 {
			if isLast && !followFinal {
				leaves = append(leaves, candidate)
				return observedFile{exists: true, regular: false, touchedDirs: dirs, touchedLeaves: leaves}, true
			}
			// Fall back to full symlink-following resolver for paths containing symlinks.
			return t.tracePathWithSymlinks(clean, followFinal)
		}
		if node.mode.IsDir() {
			dirs = append(dirs, candidate)
			if isLast {
				return observedFile{exists: true, regular: false, touchedDirs: dirs, touchedLeaves: leaves}, true
			}
			continue
		}
		if !isLast {
			return observedFile{}, false
		}
		leaves = append(leaves, candidate)
		return observedFile{
			exists:        true,
			regular:       node.mode.IsRegular(),
			size:          node.size,
			touchedDirs:   dirs,
			touchedLeaves: leaves,
		}, true
	}
}

func splitRawSegments(p string) ([]string, bool) {
	if strings.IndexByte(p, 0) >= 0 || len(p) >= 4096 {
		return nil, false
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." || len(seg) > 255 {
			return nil, false
		}
		out = append(out, seg)
	}
	return out, true
}

func (t *stageTracer) tracePathWithSymlinks(clean string, followFinal bool) (observedFile, bool) {
	remaining, ok := splitRawSegments(clean)
	if !ok || len(remaining) == 0 {
		return observedFile{}, false
	}
	var resolved []string
	var dirs []string
	var leaves []string
	addUnique := func(dst *[]string, item string) {
		if !slices.Contains(*dst, item) {
			*dst = append(*dst, item)
		}
	}
	hops := 0
	for len(remaining) > 0 {
		part := remaining[0]
		remaining = remaining[1:]
		candidate := path.Join(append(resolved, part)...)
		if len(candidate) >= 4096 {
			return observedFile{}, false
		}
		node := t.lstat(candidate)
		if !node.ok {
			return observedFile{}, false
		}
		if !node.exists {
			addUnique(&leaves, candidate)
			return observedFile{
				exists:        false,
				touchedDirs:   dirs,
				touchedLeaves: leaves,
			}, true
		}
		if node.mode&os.ModeSymlink != 0 {
			addUnique(&leaves, candidate)
			if len(remaining) == 0 && !followFinal {
				return observedFile{
					exists:        true,
					regular:       false,
					touchedDirs:   dirs,
					touchedLeaves: leaves,
				}, true
			}
			hops++
			if hops > 40 {
				return observedFile{}, false
			}
			// Symlink targets with ".." can differ between lexical resolution and
			// kernel openat2 when intermediate directories are missing; bail out to
			// the ordinary uncached lookup rather than risking a mismatch.
			linkSegments, noDotDot := splitRawSegments(node.link)
			if !noDotDot {
				return observedFile{}, false
			}
			if strings.HasPrefix(node.link, "/") {
				resolved = nil
			}
			nextRemaining := make([]string, 0, len(linkSegments)+len(remaining))
			nextRemaining = append(nextRemaining, linkSegments...)
			nextRemaining = append(nextRemaining, remaining...)
			remaining = nextRemaining
			if len(remaining) == 0 {
				return observedFile{exists: true, regular: false, touchedDirs: dirs, touchedLeaves: leaves}, true
			}
			continue
		}
		if node.mode.IsDir() {
			addUnique(&dirs, candidate)
			if len(remaining) == 0 {
				return observedFile{
					exists:        true,
					regular:       false,
					touchedDirs:   dirs,
					touchedLeaves: leaves,
				}, true
			}
			resolved = append(resolved, part)
			continue
		}
		if len(remaining) > 0 {
			return observedFile{}, false
		}
		addUnique(&leaves, candidate)
		return observedFile{
			exists:        true,
			regular:       node.mode.IsRegular(),
			size:          node.size,
			touchedDirs:   dirs,
			touchedLeaves: leaves,
		}, true
	}
	return observedFile{}, false
}

const (
	layerNodeUnknown uint8 = iota
	layerNodeMissing
	layerNodeMergedDir
	layerNodeDirty
)

type deltaTracker struct {
	layers     []string
	topPresent []map[string]struct{}
	states     []map[string]uint8
	allDirty   bool
}

func newDeltaTracker(layers []string) *deltaTracker {
	tracker := &deltaTracker{
		layers:     layers,
		topPresent: make([]map[string]struct{}, len(layers)),
		states:     make([]map[string]uint8, len(layers)),
	}
	for i, dir := range layers {
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || hasOverlayDirXattr(dir) {
			tracker.allDirty = true
			return tracker
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			tracker.allDirty = true
			return tracker
		}
		top := make(map[string]struct{}, len(entries))
		for _, entry := range entries {
			top[entry.Name()] = struct{}{}
		}
		tracker.topPresent[i] = top
		tracker.states[i] = map[string]uint8{".": layerNodeMergedDir}
	}
	return tracker
}

func topSegment(cleanRel string) string {
	if slash := strings.IndexByte(cleanRel, '/'); slash >= 0 {
		return cleanRel[:slash]
	}
	return cleanRel
}

func (d *deltaTracker) stateInLayer(layerIdx int, cleanRel string) uint8 {
	if cleanRel == "" || cleanRel == "." {
		return layerNodeMergedDir
	}
	if _, exists := d.topPresent[layerIdx][topSegment(cleanRel)]; !exists {
		return layerNodeMissing
	}
	if state, ok := d.states[layerIdx][cleanRel]; ok {
		return state
	}
	parent := path.Dir(cleanRel)
	parentState := d.stateInLayer(layerIdx, parent)
	if parentState == layerNodeMissing {
		return layerNodeMissing
	}
	if parentState == layerNodeDirty {
		return layerNodeDirty
	}
	full := filepath.Join(d.layers[layerIdx], cleanRel)
	var st unix.Stat_t
	err := unix.Lstat(full, &st)
	if errors.Is(err, unix.ENOENT) {
		d.states[layerIdx][cleanRel] = layerNodeMissing
		return layerNodeMissing
	}
	if err != nil {
		d.states[layerIdx][cleanRel] = layerNodeDirty
		return layerNodeDirty
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		d.states[layerIdx][cleanRel] = layerNodeDirty
		return layerNodeDirty
	}
	if hasOverlayDirXattr(full) {
		d.states[layerIdx][cleanRel] = layerNodeDirty
		return layerNodeDirty
	}
	d.states[layerIdx][cleanRel] = layerNodeMergedDir
	return layerNodeMergedDir
}

func (d *deltaTracker) unchanged(obs observedFile) bool {
	if d.allDirty {
		return false
	}
	for layerIdx := range d.layers {
		if len(d.topPresent[layerIdx]) == 0 {
			continue
		}
		for _, dir := range obs.touchedDirs {
			if d.stateInLayer(layerIdx, dir) == layerNodeDirty {
				return false
			}
		}
		for _, leaf := range obs.touchedLeaves {
			if d.stateInLayer(layerIdx, leaf) != layerNodeMissing {
				return false
			}
		}
	}
	return true
}

func (d *deltaTracker) unchangedAll(items []observedFile) bool {
	if d.allDirty || len(items) == 0 {
		return false
	}
	for _, item := range items {
		if !d.unchanged(item) {
			return false
		}
	}
	return true
}

// lookupFile searches the ancestor snapshot chain from newest to oldest,
// checking all overlayfs layers added above the snapshot that owns the entry.
type ancestorLookup struct {
	layers   []string
	ancestor *stageSnapshot
	trackers map[*stageSnapshot]*deltaTracker
}

func newAncestorLookup(layers []string, ancestor *stageSnapshot) *ancestorLookup {
	if ancestor == nil {
		return nil
	}
	return &ancestorLookup{
		layers:   layers,
		ancestor: ancestor,
		trackers: make(map[*stageSnapshot]*deltaTracker),
	}
}

func (a *ancestorLookup) trackerFor(snap *stageSnapshot) *deltaTracker {
	if t, ok := a.trackers[snap]; ok {
		return t
	}
	delta := a.layers[:len(a.layers)-len(snap.layers)]
	t := newDeltaTracker(delta)
	a.trackers[snap] = t
	return t
}

func (a *ancestorLookup) lookupList(pkgID packageIdentity) (observedList, bool) {
	for snap := a.ancestor; snap != nil; snap = snap.parent {
		if entry, ok := snap.lists[pkgID]; ok {
			if a.trackerFor(snap).unchangedAll(entry.deps) {
				return entry, true
			}
			return observedList{}, false
		}
	}
	return observedList{}, false
}

func (a *ancestorLookup) lookupFile(name string) (observedFile, bool) {
	for snap := a.ancestor; snap != nil; snap = snap.parent {
		if entry, ok := snap.files[name]; ok {
			if a.trackerFor(snap).unchanged(entry) {
				return entry, true
			}
			return observedFile{}, false
		}
	}
	return observedFile{}, false
}

func hasOverlayDirXattr(full string) bool {
	n, err := unix.Llistxattr(full, nil)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
		return false
	}
	if err != nil {
		return true
	}
	if n == 0 {
		return false
	}
	buf := make([]byte, n)
	n, err = unix.Llistxattr(full, buf)
	if err != nil {
		return true
	}
	for _, attr := range strings.Split(string(buf[:n]), "\x00") {
		switch attr {
		case "trusted.overlay.opaque", "user.overlay.opaque",
			"trusted.overlay.redirect", "user.overlay.redirect":
			return true
		}
	}
	return false
}
